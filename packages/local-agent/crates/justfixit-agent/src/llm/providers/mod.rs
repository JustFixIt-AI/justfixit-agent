//! Cloud LLM provider adapters.
//!
//! All cloud providers (DeepSeek, Groq, Cerebras, Google, xAI, OpenRouter, Anthropic)
//! share the OpenAI-compatible chat completions API format. The
//! `OpenAiCompatibleProvider` handles the HTTP layer; individual provider
//! modules just configure endpoints, models, and pricing.

pub mod openai_compatible;

pub use openai_compatible::{
  CloudProviderConfig, CloudTaskType, CostRecord, OpenAiCompatibleProvider, ProviderKind,
};
