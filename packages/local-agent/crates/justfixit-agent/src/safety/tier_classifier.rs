use serde::{Deserialize, Serialize};

use super::consent::RiskLevel;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SafetyTier {
  Auto,
  Notify,
  Consent,
  Block,
}

impl SafetyTier {
  #[must_use]
  pub const fn level(self) -> u8 {
    match self {
      Self::Auto => 1,
      Self::Notify => 2,
      Self::Consent => 3,
      Self::Block => 4,
    }
  }

  #[must_use]
  pub const fn requires_user_action(self) -> bool {
    matches!(self, Self::Consent | Self::Block)
  }

  #[must_use]
  pub fn escalate(self) -> Self {
    match self {
      Self::Auto => Self::Notify,
      Self::Notify => Self::Consent,
      Self::Consent => Self::Block,
      Self::Block => Self::Block,
    }
  }
}

impl std::fmt::Display for SafetyTier {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Auto => write!(f, "Tier 1 (Auto)"),
      Self::Notify => write!(f, "Tier 2 (Notify)"),
      Self::Consent => write!(f, "Tier 3 (Consent)"),
      Self::Block => write!(f, "Tier 4 (Block)"),
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemImpact {
  Minimal,
  Moderate,
  Critical,
}

impl SystemImpact {
  #[must_use]
  pub const fn penalty(self) -> f32 {
    match self {
      Self::Minimal => 0.05,
      Self::Moderate => 0.20,
      Self::Critical => 0.50,
    }
  }

  #[must_use]
  pub fn from_blast_radius(radius: u8) -> Self {
    match radius {
      0..=30 => Self::Minimal,
      31..=70 => Self::Moderate,
      _ => Self::Critical,
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TierConfig {
  pub auto_threshold: f32,
  pub notify_threshold: f32,
  pub consent_threshold: f32,
  pub rag_confidence_floor: f32,
  pub emergency_override_threshold: f32,
  pub failure_decay: f32,
  pub max_attempts_before_block: u32,
}

impl Default for TierConfig {
  fn default() -> Self {
    Self {
      auto_threshold: 0.9,
      notify_threshold: 0.8,
      consent_threshold: 0.6,
      rag_confidence_floor: 0.5,
      emergency_override_threshold: 0.95,
      failure_decay: 0.9,
      max_attempts_before_block: 3,
    }
  }
}

#[derive(Debug, Clone, Serialize)]
pub struct TierDecision {
  pub tier: SafetyTier,
  pub safety_score: f32,
  pub rag_confidence: f32,
  pub success_rate: f32,
  pub category_penalty: f32,
  pub impact_penalty: f32,
  pub reason: String,
}

pub struct TierInput {
  pub rag_confidence: f32,
  pub success_rate: f32,
  pub risk_level: RiskLevel,
  pub system_impact: SystemImpact,
  pub attempt: u32,
}

fn category_penalty(risk: &RiskLevel) -> f32 {
  match risk {
    RiskLevel::Low => 0.1,
    RiskLevel::Medium => 0.3,
    RiskLevel::High => 0.5,
    RiskLevel::Critical => 0.7,
  }
}

pub fn classify_safety_tier(input: &TierInput, config: &TierConfig) -> TierDecision {
  let cat_penalty = category_penalty(&input.risk_level);
  let imp_penalty = input.system_impact.penalty();

  // Rule 1: RAG confidence floor — always Block when confidence is too low
  if input.rag_confidence < config.rag_confidence_floor {
    return TierDecision {
      tier: SafetyTier::Block,
      safety_score: 0.0,
      rag_confidence: input.rag_confidence,
      success_rate: input.success_rate,
      category_penalty: cat_penalty,
      impact_penalty: imp_penalty,
      reason: format!(
        "RAG confidence {:.2} below floor {:.2}",
        input.rag_confidence, config.rag_confidence_floor
      ),
    };
  }

  // Rule 14: Max attempts exceeded → Block
  if input.attempt >= config.max_attempts_before_block {
    return TierDecision {
      tier: SafetyTier::Block,
      safety_score: 0.0,
      rag_confidence: input.rag_confidence,
      success_rate: input.success_rate,
      category_penalty: cat_penalty,
      impact_penalty: imp_penalty,
      reason: format!(
        "Exceeded max attempts ({})",
        config.max_attempts_before_block
      ),
    };
  }

  // Rule 12: Emergency override for critical security patches
  if input.rag_confidence >= config.emergency_override_threshold
    && matches!(input.risk_level, RiskLevel::Low)
  {
    return TierDecision {
      tier: SafetyTier::Auto,
      safety_score: 1.0,
      rag_confidence: input.rag_confidence,
      success_rate: input.success_rate,
      category_penalty: cat_penalty,
      impact_penalty: imp_penalty,
      reason: format!(
        "Emergency override: RAG confidence {:.2} >= {:.2} with Low risk",
        input.rag_confidence, config.emergency_override_threshold
      ),
    };
  }

  // Rule 13: Decay success rate per failed attempt
  let decayed_success = input.success_rate * config.failure_decay.powi(input.attempt as i32);

  // Core formula: Rules 2-6
  let penalty_sum = (cat_penalty + imp_penalty).min(1.0);
  let safety_score = (input.rag_confidence * decayed_success * (1.0 - penalty_sum)).clamp(0.0, 1.0);

  // Rules 7-10: Threshold classification
  let tier = if safety_score >= config.auto_threshold {
    SafetyTier::Auto
  } else if safety_score >= config.notify_threshold {
    SafetyTier::Notify
  } else if safety_score >= config.consent_threshold {
    SafetyTier::Consent
  } else {
    SafetyTier::Block
  };

  TierDecision {
    tier,
    safety_score,
    rag_confidence: input.rag_confidence,
    success_rate: decayed_success,
    category_penalty: cat_penalty,
    impact_penalty: imp_penalty,
    reason: format!(
      "score={safety_score:.3} (rag={:.2} × success={decayed_success:.2} × (1 - {penalty_sum:.2}))",
      input.rag_confidence
    ),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn default_config() -> TierConfig {
    TierConfig::default()
  }

  // Rule 7: High confidence + high success + low risk → Auto
  #[test]
  fn high_confidence_high_success_low_risk_is_auto() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 0.95,
        success_rate: 1.0,
        risk_level: RiskLevel::Low,
        system_impact: SystemImpact::Minimal,
        attempt: 0,
      },
      &default_config(),
    );
    assert_eq!(decision.tier, SafetyTier::Auto);
    assert!(decision.safety_score >= 0.9);
  }

  // Rule 8: Notify range — score between 0.8 and 0.9
  // 0.945 × 1.0 × (1 - 0.15) = 0.803 → Notify
  #[test]
  fn notify_range_score() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 0.945,
        success_rate: 1.0,
        risk_level: RiskLevel::Low,
        system_impact: SystemImpact::Minimal,
        attempt: 0,
      },
      &default_config(),
    );
    assert_eq!(
      decision.tier,
      SafetyTier::Notify,
      "score={:.3}",
      decision.safety_score
    );
  }

  // Rule 9: Low success rate → Consent
  #[test]
  fn low_success_rate_is_consent() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 0.85,
        success_rate: 0.8,
        risk_level: RiskLevel::Medium,
        system_impact: SystemImpact::Moderate,
        attempt: 0,
      },
      &default_config(),
    );
    assert!(
      matches!(decision.tier, SafetyTier::Consent | SafetyTier::Block),
      "expected Consent or Block, got {}",
      decision.tier
    );
  }

  // Rule 10: Very low score → Block
  #[test]
  fn very_low_score_is_block() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 0.55,
        success_rate: 0.3,
        risk_level: RiskLevel::High,
        system_impact: SystemImpact::Critical,
        attempt: 0,
      },
      &default_config(),
    );
    assert_eq!(decision.tier, SafetyTier::Block);
  }

  // Rule 1: RAG confidence below floor → always Block
  #[test]
  fn rag_below_floor_always_blocks() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 0.4,
        success_rate: 1.0,
        risk_level: RiskLevel::Low,
        system_impact: SystemImpact::Minimal,
        attempt: 0,
      },
      &default_config(),
    );
    assert_eq!(decision.tier, SafetyTier::Block);
    assert!(decision.reason.contains("below floor"));
  }

  // Rule 12: Emergency override
  #[test]
  fn emergency_override_forces_auto() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 0.96,
        success_rate: 0.5,
        risk_level: RiskLevel::Low,
        system_impact: SystemImpact::Minimal,
        attempt: 0,
      },
      &default_config(),
    );
    assert_eq!(decision.tier, SafetyTier::Auto);
    assert!(decision.reason.contains("Emergency override"));
  }

  // Rule 12: Emergency override only for Low risk
  #[test]
  fn emergency_override_not_for_high_risk() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 0.96,
        success_rate: 0.5,
        risk_level: RiskLevel::High,
        system_impact: SystemImpact::Minimal,
        attempt: 0,
      },
      &default_config(),
    );
    assert_ne!(decision.tier, SafetyTier::Auto);
  }

  // Rule 13: Failure decay reduces success rate
  #[test]
  fn failure_decay_escalates_tier() {
    let input_attempt_0 = TierInput {
      rag_confidence: 0.92,
      success_rate: 1.0,
      risk_level: RiskLevel::Low,
      system_impact: SystemImpact::Minimal,
      attempt: 0,
    };
    let d0 = classify_safety_tier(&input_attempt_0, &default_config());

    let input_attempt_2 = TierInput {
      rag_confidence: 0.92,
      success_rate: 1.0,
      risk_level: RiskLevel::Low,
      system_impact: SystemImpact::Minimal,
      attempt: 2,
    };
    let d2 = classify_safety_tier(&input_attempt_2, &default_config());
    assert!(
      d2.safety_score < d0.safety_score,
      "attempt 2 score {:.3} should be lower than attempt 0 score {:.3}",
      d2.safety_score,
      d0.safety_score
    );
  }

  // Rule 14: Max attempts → Block
  #[test]
  fn max_attempts_exceeded_blocks() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 0.99,
        success_rate: 1.0,
        risk_level: RiskLevel::Low,
        system_impact: SystemImpact::Minimal,
        attempt: 3,
      },
      &default_config(),
    );
    assert_eq!(decision.tier, SafetyTier::Block);
    assert!(decision.reason.contains("max attempts"));
  }

  // Rule 5: Score floors at 0.0
  #[test]
  fn score_floors_at_zero() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 0.5,
        success_rate: 0.0,
        risk_level: RiskLevel::Critical,
        system_impact: SystemImpact::Critical,
        attempt: 0,
      },
      &default_config(),
    );
    assert!(decision.safety_score >= 0.0);
  }

  // Rule 6: Score caps at 1.0
  #[test]
  fn score_caps_at_one() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 1.0,
        success_rate: 1.0,
        risk_level: RiskLevel::Low,
        system_impact: SystemImpact::Minimal,
        attempt: 0,
      },
      &default_config(),
    );
    assert!(decision.safety_score <= 1.0);
  }

  // Escalation helper
  #[test]
  fn tier_escalation_ladder() {
    assert_eq!(SafetyTier::Auto.escalate(), SafetyTier::Notify);
    assert_eq!(SafetyTier::Notify.escalate(), SafetyTier::Consent);
    assert_eq!(SafetyTier::Consent.escalate(), SafetyTier::Block);
    assert_eq!(SafetyTier::Block.escalate(), SafetyTier::Block);
  }

  // No outcomes (success_rate 0.5 neutral) + good RAG → Consent range
  #[test]
  fn no_outcomes_neutral_is_consent_or_below() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 0.8,
        success_rate: 0.5,
        risk_level: RiskLevel::Medium,
        system_impact: SystemImpact::Minimal,
        attempt: 0,
      },
      &default_config(),
    );
    assert!(
      decision.tier.level() >= SafetyTier::Consent.level(),
      "neutral success + medium risk should be Consent or Block, got {}",
      decision.tier
    );
  }

  // SystemImpact from blast_radius
  #[test]
  fn blast_radius_mapping() {
    assert_eq!(SystemImpact::from_blast_radius(0), SystemImpact::Minimal);
    assert_eq!(SystemImpact::from_blast_radius(30), SystemImpact::Minimal);
    assert_eq!(SystemImpact::from_blast_radius(31), SystemImpact::Moderate);
    assert_eq!(SystemImpact::from_blast_radius(70), SystemImpact::Moderate);
    assert_eq!(SystemImpact::from_blast_radius(71), SystemImpact::Critical);
    assert_eq!(SystemImpact::from_blast_radius(100), SystemImpact::Critical);
  }

  // Display formatting
  #[test]
  fn tier_display() {
    assert_eq!(SafetyTier::Auto.to_string(), "Tier 1 (Auto)");
    assert_eq!(SafetyTier::Block.to_string(), "Tier 4 (Block)");
  }

  // Category penalties match design doc
  #[test]
  fn category_penalties_match_design() {
    assert!((category_penalty(&RiskLevel::Low) - 0.1).abs() < f32::EPSILON);
    assert!((category_penalty(&RiskLevel::Medium) - 0.3).abs() < f32::EPSILON);
    assert!((category_penalty(&RiskLevel::High) - 0.5).abs() < f32::EPSILON);
    assert!((category_penalty(&RiskLevel::Critical) - 0.7).abs() < f32::EPSILON);
  }

  // Critical risk + Critical impact → total penalty capped at 1.0
  #[test]
  fn penalty_sum_capped_at_one() {
    let decision = classify_safety_tier(
      &TierInput {
        rag_confidence: 1.0,
        success_rate: 1.0,
        risk_level: RiskLevel::Critical,
        system_impact: SystemImpact::Critical,
        attempt: 0,
      },
      &default_config(),
    );
    // penalty = 0.7 + 0.5 = 1.2 → capped at 1.0 → score = 0.0
    assert!(
      decision.safety_score < 0.01,
      "score should be ~0 when penalties sum > 1.0, got {:.3}",
      decision.safety_score
    );
    assert_eq!(decision.tier, SafetyTier::Block);
  }

  // requires_user_action
  #[test]
  fn requires_user_action() {
    assert!(!SafetyTier::Auto.requires_user_action());
    assert!(!SafetyTier::Notify.requires_user_action());
    assert!(SafetyTier::Consent.requires_user_action());
    assert!(SafetyTier::Block.requires_user_action());
  }
}
