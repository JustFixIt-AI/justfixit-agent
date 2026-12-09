pub mod builder;
pub mod cloud;
pub mod context;
pub mod corpus;
pub mod embed;
pub mod error;
pub mod fts;
pub mod hybrid;
pub mod jfx_index;
pub mod learning;
pub mod schema;
pub mod sync;
pub mod tls;
pub mod types;
pub mod vec;

pub use builder::{CorpusSources, build_corpus_from_sources};
pub use cloud::{CloudChunk, CloudRagClient, CloudRagConfig};
pub use context::RagContext;
pub use corpus::CorpusBuilder;
pub use embed::{Embedder, OllamaEmbedder, PrecomputedEmbedder};
pub use error::{RagError, Result};
pub use fts::{FtsSearcher, SearchQuery, SearchResult};
pub use hybrid::{FusionConfig, HybridResult, HybridSearcher};
pub use jfx_index::{
  JfxDiagnostics, JfxMetadata, JfxPackageManifest, build_jfx_index, build_jfx_index_with_embedder,
  index_jfx_embeddings, index_jfx_packages, parse_manifest,
};
pub use learning::{FixScore, LearningEngine};
pub use sync::{CorpusSyncClient, EmergingIssue, SyncConfig, SyncManifest, SyncStats};
pub use types::{
  CorpusStats, DocType, FixDocument, OutcomeDocument, ResearchDocument, SignatureDocument,
  TrainingPairDocument, VersionMappingDocument,
};
pub use vec::{VecResult, create_vec_tables, init_vec_extension, insert_embedding, search_similar};
