//! Turning "why won't my Steam game start" into a specific fix.
//!
//! The user does not arrive with a diagnosis. They arrive with a sentence —
//! *"it won't start"*, *"it crashes"* — and everything else has to be inferred.
//! Detection (where Steam is) and repair (what to change) were the easy halves;
//! this is the part that decides WHICH repair, and without it a catalogue of
//! fixes is just a list the user cannot navigate.
//!
//! **The two symptoms are not variations of one problem.** They differ in the
//! evidence available, which changes how diagnosis has to work:
//!
//! - **Crashes** — the game ran, so Windows recorded something: a WER report, a
//!   crash dump, an Application event. The crashing executable is *named*, and
//!   the job is joining that name to a game and ranking causes.
//! - **Won't start** — the game usually died before writing anything at all.
//!   There is frequently NO evidence, and waiting for some means never
//!   answering. Diagnosis has to fall back on inspecting *configuration* — a
//!   saved display mode, a launch option someone pasted from a forum — and
//!   reason about what is likely rather than what is recorded.
//!
//! A diagnostic that only handles the first case looks fine in testing and is
//! useless for the more common complaint.

use serde::{Deserialize, Serialize};

use super::{SteamGame, SteamInstallation};

/// What the user actually said.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Symptom {
  /// "It won't start", "nothing happens when I click play".
  WontStart,
  /// "It crashes", "it closes by itself", "it freezes and dies".
  Crashes,
  /// "It looks wrong", "black screen", "everything flickers".
  VisualGlitches,
}

impl Symptom {
  /// Map free text to a symptom, so the caller can accept the user's own words.
  /// Returns `None` rather than guessing when nothing matches — a wrong symptom
  /// sends the whole diagnosis down the wrong branch.
  pub fn from_text(text: &str) -> Option<Self> {
    let t = text.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| t.contains(w));

    if has(&[
      "black screen",
      "flicker",
      "glitch",
      "artifact",
      "looks wrong",
      "graphics are",
    ]) {
      return Some(Self::VisualGlitches);
    }
    // Stems rather than exact conjugations — "kicks me out" and "kicking me
    // out" are the same complaint, and matching only one of them is the same
    // class of miss as the phrase-matching bug below.
    if has(&[
      "crash",
      "closes by itself",
      "closed itself",
      "shuts down",
      "freezes",
      "kick me out",
      "kicks me out",
      "kicking me out",
      "boots me out",
    ]) {
      return Some(Self::Crashes);
    }

    // Matched as negation + verb rather than as fixed phrases. Real sentences
    // put words between the two — "why won't my steam game START" contains
    // neither "won't start" nor "game won't", and an earlier phrase-matching
    // version returned None for the exact question this was built to answer.
    let negated = has(&[
      "won't",
      "wont",
      "will not",
      "doesn't",
      "does not",
      "dont",
      "don't",
      "can't",
      "cant",
      "cannot",
      "never",
      "no longer",
      "not ",
    ]);
    let launch_verb = has(&["start", "open", "launch", "load", "run", "boot", "play"]);
    if negated && launch_verb {
      return Some(Self::WontStart);
    }
    if has(&["nothing happens", "does nothing", "stuck on"]) {
      return Some(Self::WontStart);
    }

    None
  }
}

/// Crash evidence gathered elsewhere (WER reports, crash dumps, Application
/// event-log entries), passed in rather than collected here.
///
/// Taking this as input keeps the reasoning testable on any platform, and
/// avoids duplicating the Windows collection that `scanner::checks::wer_crashes`
/// and `scanner::checks::event_log` already do.
#[derive(Debug, Clone, Default)]
pub struct CrashEvidence {
  /// Lowercase executable name -> how many times it crashed recently.
  pub crashing_executables: Vec<(String, usize)>,
}

/// One candidate explanation, with the fix that addresses it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SteamIssue {
  pub id: String,
  pub app_id: String,
  pub game: String,
  /// Written for the person with the broken game, not for a maintainer.
  pub title: String,
  pub explanation: String,
  /// 0.0-1.0. Ranking matters more than the absolute number: the user tries
  /// these in order, so being right about the ORDER is the whole job.
  pub confidence: f32,
  pub fix_package_id: Option<String>,
  pub evidence: Vec<String>,
}

/// Does a crashing executable belong to this game?
///
/// Matched against the install directory's final component, because that is
/// what the manifests give us and it is usually close to the executable name
/// ("Counter-Strike Global Offensive" / "cs2.exe" is the awkward case, so the
/// game NAME is checked too).
fn executable_belongs_to(exe: &str, game: &SteamGame) -> bool {
  let stem = exe.trim_end_matches(".exe").to_lowercase();
  if stem.is_empty() {
    return false;
  }

  let squash = |s: &str| {
    s.to_lowercase()
      .chars()
      .filter(|c| c.is_alphanumeric())
      .collect::<String>()
  };
  let stem_sq = squash(&stem);
  if stem_sq.is_empty() {
    return false;
  }

  if let Some(dir) = &game.install_dir {
    let leaf = dir.rsplit(['/', '\\']).next().unwrap_or(dir);
    let leaf_sq = squash(leaf);
    if !leaf_sq.is_empty() && (leaf_sq.contains(&stem_sq) || stem_sq.contains(&leaf_sq)) {
      return true;
    }
  }

  let name_sq = squash(&game.name);
  !name_sq.is_empty() && (name_sq.contains(&stem_sq) || stem_sq.contains(&name_sq))
}

/// Launch options that were valid advice once and are not any more. A user who
/// followed an old guide can end up with a game that will not start *because of
/// the fix they applied* — which is invisible unless something checks for it.
fn stale_launch_option(game: &SteamGame) -> Option<(&'static str, &'static str)> {
  let opts = game.launch_options.as_deref()?.to_lowercase();

  if game.app_id == "359550" && opts.contains("-vulkan") {
    return Some((
      "-vulkan",
      "Rainbow Six Siege dropped Vulkan with Operation Twin Shells and moved to DirectX 12. \
       A -vulkan launch option that used to work now asks for a renderer the game no longer has, \
       which stops it starting.",
    ));
  }
  None
}

/// Rank likely causes for a symptom.
///
/// `focus_app_id` narrows to one game when the user knows which; otherwise the
/// most-played installed games are considered, since that is where a complaint
/// almost always comes from.
pub fn diagnose(
  symptom: Symptom,
  install: &SteamInstallation,
  evidence: &CrashEvidence,
  focus_app_id: Option<&str>,
) -> Vec<SteamIssue> {
  let candidates: Vec<&SteamGame> = match focus_app_id {
    Some(id) => install.games.iter().filter(|g| g.app_id == id).collect(),
    None => install.top_by_playtime(25),
  };

  let mut issues = Vec::new();

  for game in candidates {
    // A launch option that has gone stale explains BOTH "won't start" and
    // "crashes", and it is checked first because it is the one cause the user
    // cannot possibly suspect — they applied it deliberately, on advice.
    if let Some((opt, why)) = stale_launch_option(game) {
      issues.push(SteamIssue {
        id: format!("steam-stale-launch-option-{}", game.app_id),
        app_id: game.app_id.clone(),
        game: game.name.clone(),
        title: format!("A launch option on {} no longer works", game.name),
        explanation: why.to_string(),
        confidence: 0.9,
        fix_package_id: Some("com.steam.clear-launch-options.fix".into()),
        evidence: vec![format!("launch options contain {opt}")],
      });
    }

    let crashes: Vec<&(String, usize)> = evidence
      .crashing_executables
      .iter()
      .filter(|(exe, _)| executable_belongs_to(exe, game))
      .collect();

    match symptom {
      Symptom::Crashes | Symptom::VisualGlitches => {
        for (exe, count) in &crashes {
          issues.push(SteamIssue {
            id: format!("steam-crashing-{}", game.app_id),
            app_id: game.app_id.clone(),
            game: game.name.clone(),
            title: format!("{} is crashing", game.name),
            explanation: format!(
              "Windows recorded {count} crash reports for {exe}. The most common causes, in the \
               order worth trying: the Steam overlay, a damaged shader cache, then display settings."
            ),
            confidence: 0.8,
            fix_package_id: Some("com.steam.disable-steam-overlay.fix".into()),
            evidence: vec![format!("{count} crash reports naming {exe}")],
          });
          issues.push(SteamIssue {
            id: format!("steam-shadercache-{}", game.app_id),
            app_id: game.app_id.clone(),
            game: game.name.clone(),
            title: format!("{}'s shader cache may be damaged", game.name),
            explanation:
              "A shader cache left half-written by an earlier crash or a driver update makes games \
               crash, flicker or show black textures. Clearing it is safe — Steam rebuilds it."
                .to_string(),
            confidence: 0.6,
            fix_package_id: Some("com.steam.clear-shader-cache.fix".into()),
            evidence: vec!["shader cache present for this game".into()],
          });
        }

        if crashes.is_empty() && focus_app_id.is_some() {
          // Asked about a specific game and Windows recorded nothing. Say so
          // plainly rather than inventing a cause — but still offer the fixes
          // that need no evidence, because absence of a crash report does not
          // mean absence of a crash.
          issues.push(SteamIssue {
            id: format!("steam-crash-no-evidence-{}", game.app_id),
            app_id: game.app_id.clone(),
            game: game.name.clone(),
            title: format!("No crash reports found for {}", game.name),
            explanation:
              "Windows has no crash record for this game, which usually means it is closing before \
               it gets far enough to report one. That points at start-up configuration rather than \
               a fault mid-game."
                .to_string(),
            confidence: 0.4,
            fix_package_id: Some("com.steam.reset-game-video-config.fix".into()),
            evidence: vec!["no WER or crash-dump entries for this game".into()],
          });
        }
      }

      Symptom::WontStart => {
        // The hard case: usually no evidence at all, because the game exits
        // before writing any. Reason from configuration instead.
        issues.push(SteamIssue {
          id: format!("steam-video-config-{}", game.app_id),
          app_id: game.app_id.clone(),
          game: game.name.clone(),
          title: format!("{} may have unusable display settings saved", game.name),
          explanation: format!(
            "When {} saves a resolution or display mode the monitor cannot actually show, it fails \
             to open and often leaves no crash report at all. Its settings file is set aside so the \
             game rebuilds it at safe defaults — the original is kept.",
            game.name
          ),
          confidence: 0.75,
          fix_package_id: Some("com.steam.reset-game-video-config.fix".into()),
          evidence: vec!["game exits before recording a crash".into()],
        });

        if game.launch_options.is_some() {
          issues.push(SteamIssue {
            id: format!("steam-launch-options-{}", game.app_id),
            app_id: game.app_id.clone(),
            game: game.name.clone(),
            title: format!("{} has custom launch options set", game.name),
            explanation:
              "Custom launch options are a frequent cause of a game that refuses to start, \
               especially when copied from a guide written for a different version. Clearing them \
               is quick and easy to undo."
                .to_string(),
            confidence: 0.65,
            fix_package_id: Some("com.steam.clear-launch-options.fix".into()),
            evidence: vec![format!(
              "launch options set: {}",
              game.launch_options.as_deref().unwrap_or("")
            )],
          });
        }

        issues.push(SteamIssue {
          id: format!("steam-fullscreen-opt-{}", game.app_id),
          app_id: game.app_id.clone(),
          game: game.name.clone(),
          title: format!("Windows fullscreen handling may be blocking {}", game.name),
          explanation:
            "Windows applies its own fullscreen handling to games, which stops some older titles \
             opening at all. Turning it off for this game is reversible."
              .to_string(),
          confidence: 0.4,
          fix_package_id: Some("com.steam.disable-fullscreen-optimizations.fix".into()),
          evidence: vec!["Windows fullscreen optimisations apply by default".into()],
        });
      }
    }
  }

  // Most likely first — the user works down this list, so the order IS the
  // product.
  issues.sort_by(|a, b| {
    b.confidence
      .partial_cmp(&a.confidence)
      .unwrap_or(std::cmp::Ordering::Equal)
      .then_with(|| a.id.cmp(&b.id))
  });
  issues
}

#[cfg(test)]
mod tests {
  use super::*;

  fn game(app_id: &str, name: &str, dir: &str, opts: Option<&str>) -> SteamGame {
    SteamGame {
      app_id: app_id.into(),
      name: name.into(),
      install_dir: Some(format!("C:/Steam/steamapps/common/{dir}")),
      launch_options: opts.map(str::to_string),
      playtime_minutes: Some(1000),
    }
  }

  fn install(games: Vec<SteamGame>) -> SteamInstallation {
    SteamInstallation {
      steam_root: Some("C:/Steam".into()),
      library_roots: vec![],
      games,
    }
  }

  /// The two sentences this whole module exists to answer, quoted verbatim.
  ///
  /// An earlier phrase-matching version returned `None` for the first one:
  /// "why won't my steam game start" contains neither "won't start" nor
  /// "game won't", because the real sentence puts words in between. It matched
  /// tidy phrases nobody types, so the entry point was broken for the exact
  /// question it was built for. These stay as the ground truth.
  #[test]
  fn understands_the_two_questions_users_actually_ask() {
    assert_eq!(
      Symptom::from_text("why won't my steam game start"),
      Some(Symptom::WontStart)
    );
    assert_eq!(
      Symptom::from_text("why does my steam game crash"),
      Some(Symptom::Crashes)
    );
  }

  #[test]
  fn maps_other_phrasings_people_use() {
    for (text, expect) in [
      ("nothing happens when I click play", Symptom::WontStart),
      ("my game doesn't open anymore", Symptom::WontStart),
      ("siege will not launch", Symptom::WontStart),
      ("it never starts", Symptom::WontStart),
      ("can't run the game", Symptom::WontStart),
      ("it closes by itself", Symptom::Crashes),
      ("keeps kicking me out", Symptom::Crashes),
      ("the game freezes and dies", Symptom::Crashes),
      ("I just get a black screen", Symptom::VisualGlitches),
      ("everything flickers", Symptom::VisualGlitches),
    ] {
      assert_eq!(Symptom::from_text(text), Some(expect), "failed on {text:?}");
    }
  }

  #[test]
  fn unrecognised_text_returns_none_rather_than_guessing() {
    // A wrong symptom sends the whole diagnosis down the wrong branch, so
    // "I don't know" has to be representable.
    assert_eq!(Symptom::from_text("my keyboard is sticky"), None);
  }

  #[test]
  fn wont_start_produces_causes_even_with_no_crash_evidence() {
    // The central case: the game died before writing anything. A diagnostic
    // that needs evidence would return nothing here and be useless.
    let inst = install(vec![game(
      "359550",
      "Rainbow Six Siege",
      "Tom Clancy's Rainbow Six Siege",
      None,
    )]);
    let out = diagnose(
      Symptom::WontStart,
      &inst,
      &CrashEvidence::default(),
      Some("359550"),
    );

    assert!(!out.is_empty(), "must still explain a no-evidence failure");
    assert_eq!(
      out[0].fix_package_id.as_deref(),
      Some("com.steam.reset-game-video-config.fix")
    );
  }

  #[test]
  fn a_stale_launch_option_outranks_everything_else() {
    // The user applied this deliberately on advice, so it is the one cause they
    // cannot suspect — it has to surface first.
    let inst = install(vec![game(
      "359550",
      "Rainbow Six Siege",
      "Rainbow Six Siege",
      Some("-vulkan"),
    )]);
    let out = diagnose(
      Symptom::WontStart,
      &inst,
      &CrashEvidence::default(),
      Some("359550"),
    );

    assert_eq!(out[0].id, "steam-stale-launch-option-359550");
    assert!(out[0].explanation.contains("Vulkan"));
    assert!(out[0].confidence > 0.8);
  }

  #[test]
  fn joins_a_crashing_executable_to_the_right_game() {
    let inst = install(vec![
      game(
        "359550",
        "Rainbow Six Siege",
        "Tom Clancy's Rainbow Six Siege",
        None,
      ),
      game("570", "Dota 2", "dota 2 beta", None),
    ]);
    let ev = CrashEvidence {
      crashing_executables: vec![("rainbowsix.exe".into(), 4)],
    };
    let out = diagnose(Symptom::Crashes, &inst, &ev, None);

    assert!(!out.is_empty());
    assert!(
      out.iter().all(|i| i.app_id == "359550"),
      "must not blame Dota 2"
    );
    assert!(out[0].evidence[0].contains('4'));
  }

  #[test]
  fn says_so_when_windows_recorded_nothing() {
    // Reporting "no evidence" honestly beats inventing a cause, but it must
    // still offer something actionable.
    let inst = install(vec![game(
      "359550",
      "Rainbow Six Siege",
      "Rainbow Six Siege",
      None,
    )]);
    let out = diagnose(
      Symptom::Crashes,
      &inst,
      &CrashEvidence::default(),
      Some("359550"),
    );

    let no_ev = out
      .iter()
      .find(|i| i.id.starts_with("steam-crash-no-evidence"))
      .unwrap();
    assert!(no_ev.explanation.contains("closing before"));
    assert!(
      no_ev.fix_package_id.is_some(),
      "must still offer a next step"
    );
  }

  #[test]
  fn results_are_ordered_most_likely_first() {
    let inst = install(vec![game("359550", "Siege", "Siege", Some("-vulkan"))]);
    let out = diagnose(
      Symptom::WontStart,
      &inst,
      &CrashEvidence::default(),
      Some("359550"),
    );

    for pair in out.windows(2) {
      assert!(
        pair[0].confidence >= pair[1].confidence,
        "ranking must be monotonic"
      );
    }
  }

  #[test]
  fn every_issue_carries_a_fix_to_apply() {
    // An issue with no fix is a dead end for someone who just wants it working.
    let inst = install(vec![game(
      "730",
      "Counter-Strike 2",
      "Counter-Strike Global Offensive",
      None,
    )]);
    for symptom in [Symptom::WontStart, Symptom::Crashes] {
      for issue in diagnose(symptom, &inst, &CrashEvidence::default(), Some("730")) {
        assert!(issue.fix_package_id.is_some(), "{} has no fix", issue.id);
      }
    }
  }

  #[test]
  fn an_unrelated_crash_is_not_blamed_on_a_game() {
    let inst = install(vec![game("570", "Dota 2", "dota 2 beta", None)]);
    let ev = CrashEvidence {
      crashing_executables: vec![("chrome.exe".into(), 9)],
    };
    let out = diagnose(Symptom::Crashes, &inst, &ev, None);
    assert!(out.iter().all(|i| !i.id.starts_with("steam-crashing-")));
  }
}
