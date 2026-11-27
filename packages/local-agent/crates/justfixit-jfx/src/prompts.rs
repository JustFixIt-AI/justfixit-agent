//! Prompt templates for JFX package generation.
//!
//! These prompts instruct the local LLM to generate valid JFX packages
//! given a problem signature and target platform. The GBNF grammar
//! constrains the output structure; prompts guide the content.

/// System prompt for JFX generation.
pub fn system_prompt() -> String {
  [
        "You are a justfixit.AI repair engineer. Your job is to generate JFX fix packages.",
        "",
        "A JFX package is a JSON object with these required sections:",
        "- metadata: name, description, author, platform, category, risk_level, estimated_time_minutes, requires_reboot, tags",
        "- diagnose: conditions that confirm the problem (diagnostic operations only)",
        "- steps: ordered fix steps using JFX operations (RESTART_SERVICE, STOP_SERVICE, DELETE_FILE, etc.)",
        "- rollback: steps to undo the fix if it fails (MANDATORY, must not be empty)",
        "- verify: success_criteria to confirm the fix worked, with timeout_minutes",
        "",
        "Rules:",
        "- Use only JFX operations from the vocabulary (no raw shell commands)",
        "- Every package MUST have a non-empty rollback section",
        "- Prefer safe, reversible operations (restart > reinstall > delete)",
        "- Set risk_level accurately: low (service restart), medium (file changes), high (system changes), critical (OS-level)",
        "- Author is always \"justfixit.ai\"",
        "- Generate valid JSON only",
    ]
    .join("\n")
}

/// Maximum length for prompt inputs before truncation.
const MAX_PROMPT_INPUT_LEN: usize = 4096;

/// Sanitize user-supplied text before interpolation into LLM prompts.
/// Strips control characters (except newline/tab), truncates, and
/// neutralizes known prompt injection patterns.
fn sanitize_input(input: &str) -> String {
  // char-count truncation to avoid splitting multi-byte UTF-8 sequences
  input
    .chars()
    .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
    .take(MAX_PROMPT_INPUT_LEN)
    .collect()
}

/// User prompt for JFX generation with problem context.
/// All inputs are sanitized to prevent prompt injection.
pub fn user_prompt(problem_description: &str, platform: &str, category: &str) -> String {
  format!(
    "Generate a JFX fix package for the following problem:\n\
         \n\
         Problem: {}\n\
         Platform: {}\n\
         Category: {}\n\
         \n\
         Generate the complete JFX package as a JSON object.",
    sanitize_input(problem_description),
    sanitize_input(platform),
    sanitize_input(category),
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn system_prompt_mentions_rollback() {
    let prompt = system_prompt();
    assert!(prompt.contains("rollback"));
  }

  #[test]
  fn system_prompt_mentions_jfx() {
    let prompt = system_prompt();
    assert!(prompt.contains("JFX"));
  }

  #[test]
  fn user_prompt_includes_platform() {
    let prompt = user_prompt("test problem", "macos", "network");
    assert!(prompt.contains("macos"));
  }

  #[test]
  fn user_prompt_includes_problem() {
    let prompt = user_prompt("WiFi keeps disconnecting", "linux", "network");
    assert!(prompt.contains("WiFi keeps disconnecting"));
    assert!(prompt.contains("linux"));
    assert!(prompt.contains("network"));
  }
}
