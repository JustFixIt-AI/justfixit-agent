//! LanceDB-backed problem signature database.
//!
//! **DEPRECATED (parked, do not wire) — SRCH-03 decision (2026-06-13)**
//!
//! Phase 30 standardised on the `justfixit-rag` sqlite-vec + Ollama
//! (nomic-embed-text, 768-dim) path. That backend is the one the live router
//! already uses (FTS5 via `SqliteRagProvider`); flipping it to `with_embedder`
//! was the minimal, coherent change.
//!
//! This LanceDB/BGE (fastembed, 384-dim) backend is parked to avoid the
//! dual-dimensionality confusion (384-dim vs 768-dim vectors in the same
//! codebase). Do NOT delete — it may be useful for future offline/embedded
//! deployments that cannot run Ollama. Do NOT wire as a second backend or the
//! two embedding spaces will collide.
//!
//! See: `docs/audits/2026-06-12-full-project-reality-audit.md` §SRCH-03,
//! `.planning/phases/30-make-v5-claims-true/30-CONTEXT.md` §3.

use super::SignatureError;
#[cfg(feature = "local-ml")]
use arrow_array::RecordBatchReader;
#[cfg(feature = "local-ml")]
use arrow_array::types::Float32Type;
#[cfg(feature = "local-ml")]
use arrow_array::{
  FixedSizeListArray, Float32Array, Int32Array, RecordBatch, RecordBatchIterator, StringArray,
};
#[cfg(feature = "local-ml")]
use arrow_schema::{DataType, Field, Schema};
#[cfg(feature = "local-ml")]
use futures::TryStreamExt;
#[cfg(feature = "local-ml")]
use lancedb::query::{ExecutableQuery, QueryBase};
use serde::{Deserialize, Serialize};
use std::path::Path;
#[cfg(feature = "local-ml")]
use std::sync::Arc;
#[cfg(feature = "local-ml")]
use tracing::{debug, instrument, warn};

/// The LanceDB table name for problem signatures.
#[cfg(feature = "local-ml")]
const TABLE_NAME: &str = "problem_signatures";

/// Number of embedding dimensions (must match the embedding model).
#[cfg(feature = "local-ml")]
const EMBEDDING_DIMS: i32 = 384;

// ---------------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------------

/// A known problem signature stored in the vector database.
///
/// Each signature maps a set of symptoms to a JFX fix package.
/// Confidence is calibrated from historical success/failure counts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProblemSignature {
  /// Unique identifier (UUID v4).
  pub id: String,
  /// Human-readable description of the problem.
  pub description: String,
  /// Symptom keywords and phrases used for embedding.
  pub symptoms: Vec<String>,
  /// ID of the JFX fix package that resolves this problem.
  pub fix_package_id: String,
  /// Target platform: "windows", "macos", "linux", or "all".
  pub platform: String,
  /// Problem category: "printer", "network", "update", "disk", etc.
  pub category: String,
  /// Number of successful fix executions.
  pub success_count: u32,
  /// Number of failed fix executions.
  pub failure_count: u32,
  /// Confidence score (0.0-1.0) based on success rate.
  pub confidence: f32,
}

/// A search result matching a problem signature.
#[derive(Debug, Clone)]
pub struct ProblemMatch {
  /// The matched problem signature.
  pub signature: ProblemSignature,
  /// Cosine similarity score (higher is more similar, 0.0-1.0 range).
  pub similarity: f32,
  /// L2 distance from the query vector (lower is closer).
  pub distance: f32,
}

// ---------------------------------------------------------------------------
// ProblemDb
// ---------------------------------------------------------------------------

/// A LanceDB-backed problem signature database.
///
/// Stores embeddings alongside metadata and supports fast approximate
/// nearest-neighbor search for symptom matching.
#[cfg(feature = "local-ml")]
pub struct ProblemDb {
  db: lancedb::Connection,
  table: Option<lancedb::Table>,
}

/// Stub `ProblemDb` compiled when the `local-ml` feature is disabled.
#[cfg(not(feature = "local-ml"))]
pub struct ProblemDb {
  _private: (),
}

#[cfg(not(feature = "local-ml"))]
impl ProblemDb {
  /// Open (or create) the problem signature database at the given path.
  pub async fn open(_db_path: &Path) -> Result<Self, SignatureError> {
    Err(SignatureError::DatabaseOpen(
      "LanceDB vector store requires the `local-ml` Cargo feature".into(),
    ))
  }

  /// Insert a problem signature with its embedding vector.
  pub async fn insert(
    &mut self,
    _signature: &ProblemSignature,
    _embedding: &[f32],
  ) -> Result<(), SignatureError> {
    Err(SignatureError::DatabaseInsert(
      "LanceDB vector store requires the `local-ml` Cargo feature".into(),
    ))
  }

  /// Insert multiple signatures with their embeddings in a single batch.
  pub async fn insert_batch(
    &mut self,
    _signatures: &[ProblemSignature],
    _embeddings: &[Vec<f32>],
  ) -> Result<(), SignatureError> {
    Err(SignatureError::DatabaseInsert(
      "LanceDB vector store requires the `local-ml` Cargo feature".into(),
    ))
  }

  /// Search for problem signatures similar to the query embedding.
  pub async fn search(
    &self,
    _query_embedding: &[f32],
    _limit: usize,
    _threshold: f32,
    _platform: Option<&str>,
  ) -> Result<Vec<ProblemMatch>, SignatureError> {
    Err(SignatureError::DatabaseQuery(
      "LanceDB vector store requires the `local-ml` Cargo feature".into(),
    ))
  }

  /// Record the outcome of a fix execution to update confidence scores.
  pub async fn record_outcome(
    &self,
    _signature_id: &str,
    _success: bool,
  ) -> Result<(), SignatureError> {
    Err(SignatureError::DatabaseQuery(
      "LanceDB vector store requires the `local-ml` Cargo feature".into(),
    ))
  }

  /// Count the number of signatures in the database.
  pub async fn count(&self) -> usize {
    0
  }
}

#[cfg(feature = "local-ml")]
impl ProblemDb {
  /// Open (or create) the problem signature database at the given path.
  ///
  /// If the table does not exist, it will be created on the first insert.
  ///
  /// # Errors
  ///
  /// Returns `SignatureError::DatabaseOpen` if the database cannot be
  /// opened or the table schema is incompatible.
  #[instrument(skip_all, fields(db_path = %db_path.display()))]
  pub async fn open(db_path: &Path) -> Result<Self, SignatureError> {
    debug!("opening problem signature database");

    let db = lancedb::connect(db_path.to_str().unwrap_or("."))
      .execute()
      .await
      .map_err(|e| SignatureError::DatabaseOpen(e.to_string()))?;

    // Try to open existing table; if it doesn't exist, table stays None
    // and will be created on first insert.
    let table = match db.open_table(TABLE_NAME).execute().await {
      Ok(t) => {
        debug!("opened existing signatures table");
        Some(t)
      }
      Err(_) => {
        debug!("signatures table does not exist yet, will create on first insert");
        None
      }
    };

    Ok(Self { db, table })
  }

  /// Insert a problem signature with its embedding vector.
  ///
  /// Creates the table on first insert if it does not exist.
  ///
  /// # Errors
  ///
  /// Returns `SignatureError::DatabaseInsert` on failure.
  #[instrument(skip_all, fields(signature_id = %signature.id))]
  pub async fn insert(
    &mut self,
    signature: &ProblemSignature,
    embedding: &[f32],
  ) -> Result<(), SignatureError> {
    debug!(id = %signature.id, "inserting problem signature");

    let batch = self.signature_to_batch(signature, embedding)?;
    let schema = batch.schema();

    if let Some(table) = &self.table {
      let batches = RecordBatchIterator::new(vec![Ok(batch)], schema);
      table
        .add(Box::new(batches) as Box<dyn RecordBatchReader + Send>)
        .execute()
        .await
        .map_err(|e| SignatureError::DatabaseInsert(e.to_string()))?;
    } else {
      debug!("creating signatures table");
      let batches = RecordBatchIterator::new(vec![Ok(batch)], schema);
      let table = self
        .db
        .create_table(
          TABLE_NAME,
          Box::new(batches) as Box<dyn RecordBatchReader + Send>,
        )
        .execute()
        .await
        .map_err(|e| SignatureError::DatabaseInsert(e.to_string()))?;
      self.table = Some(table);
    }

    debug!(id = %signature.id, "signature inserted successfully");
    Ok(())
  }

  /// Insert multiple signatures with their embeddings in a single batch.
  ///
  /// # Errors
  ///
  /// Returns `SignatureError::DatabaseInsert` on failure.
  #[instrument(skip_all, fields(count = signatures.len()))]
  pub async fn insert_batch(
    &mut self,
    signatures: &[ProblemSignature],
    embeddings: &[Vec<f32>],
  ) -> Result<(), SignatureError> {
    if signatures.len() != embeddings.len() {
      return Err(SignatureError::DatabaseInsert(
        "signatures and embeddings must have the same length".into(),
      ));
    }
    if signatures.is_empty() {
      return Ok(());
    }

    debug!(count = signatures.len(), "batch inserting signatures");

    let batch = self.signatures_to_batch(signatures, embeddings)?;
    let schema = batch.schema();

    if let Some(table) = &self.table {
      let batches = RecordBatchIterator::new(vec![Ok(batch)], schema);
      table
        .add(Box::new(batches) as Box<dyn RecordBatchReader + Send>)
        .execute()
        .await
        .map_err(|e| SignatureError::DatabaseInsert(e.to_string()))?;
    } else {
      let batches = RecordBatchIterator::new(vec![Ok(batch)], schema);
      let table = self
        .db
        .create_table(
          TABLE_NAME,
          Box::new(batches) as Box<dyn RecordBatchReader + Send>,
        )
        .execute()
        .await
        .map_err(|e| SignatureError::DatabaseInsert(e.to_string()))?;
      self.table = Some(table);
    }

    debug!("batch insert complete");
    Ok(())
  }

  /// Search for problem signatures similar to the query embedding.
  ///
  /// Returns up to `limit` results with distance below `threshold`.
  /// Results are filtered by platform (matches the given platform or "all").
  ///
  /// # Arguments
  ///
  /// * `query_embedding` - The embedding vector of the symptom text.
  /// * `limit` - Maximum number of results to return.
  /// * `threshold` - Maximum L2 distance threshold (lower = more similar).
  /// * `platform` - Target platform to filter by (e.g., "macos").
  ///
  /// # Errors
  ///
  /// Returns `SignatureError::DatabaseQuery` on failure.
  #[instrument(skip_all, fields(limit, threshold, platform))]
  pub async fn search(
    &self,
    query_embedding: &[f32],
    limit: usize,
    threshold: f32,
    platform: Option<&str>,
  ) -> Result<Vec<ProblemMatch>, SignatureError> {
    let table = match &self.table {
      Some(t) => t,
      None => {
        debug!("no table exists yet, returning empty results");
        return Ok(Vec::new());
      }
    };

    debug!(limit, threshold, "searching for similar signatures");

    let mut query = table
      .vector_search(query_embedding)
      .map_err(|e| SignatureError::DatabaseQuery(e.to_string()))?;

    query = query.limit(limit);

    if let Some(plat) = platform {
      // Strictly allowlist platform values before SQL filter interpolation (#198).
      let normalized = plat.trim().to_ascii_lowercase();
      if !matches!(normalized.as_str(), "windows" | "macos" | "linux" | "all") {
        return Err(SignatureError::DatabaseQuery(format!(
          "invalid platform filter: {plat}"
        )));
      }
      let filter = format!("platform = '{normalized}' OR platform = 'all'");
      query = query.only_if(filter);
    }

    let stream = query
      .execute()
      .await
      .map_err(|e| SignatureError::DatabaseQuery(e.to_string()))?;

    let batches: Vec<RecordBatch> = stream
      .try_collect()
      .await
      .map_err(|e| SignatureError::DatabaseQuery(e.to_string()))?;

    let mut matches = Vec::new();
    for batch in &batches {
      let parsed = self.batch_to_matches(batch, threshold)?;
      matches.extend(parsed);
    }

    debug!(found = matches.len(), "search complete");
    Ok(matches)
  }

  /// Record the outcome of a fix execution to update confidence scores.
  ///
  /// Increments either `success_count` or `failure_count` for the given
  /// signature, then recalculates the confidence score.
  ///
  /// # Errors
  ///
  /// Returns `SignatureError::DatabaseQuery` on failure.
  #[instrument(skip_all, fields(signature_id, success))]
  pub async fn record_outcome(
    &self,
    signature_id: &str,
    success: bool,
  ) -> Result<(), SignatureError> {
    let table = match &self.table {
      Some(t) => t,
      None => {
        warn!("cannot record outcome: no table exists");
        return Err(SignatureError::DatabaseQuery(
          "no signatures table exists".into(),
        ));
      }
    };

    if signature_id.is_empty()
      || signature_id.len() > 128
      || !signature_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
      return Err(SignatureError::DatabaseQuery(format!(
        "invalid signature_id: {signature_id}"
      )));
    }

    debug!(id = signature_id, success, "recording fix outcome");

    let field = if success {
      "success_count"
    } else {
      "failure_count"
    };

    // Update the count field
    table
      .update()
      .only_if(format!("id = '{}'", signature_id))
      .column(field, format!("{} + 1", field))
      .execute()
      .await
      .map_err(|e| SignatureError::DatabaseQuery(e.to_string()))?;

    // Recalculate confidence = success_count / (success_count + failure_count)
    table
      .update()
      .only_if(format!("id = '{}'", signature_id))
      .column(
        "confidence",
        "CAST(success_count AS FLOAT) / CAST(success_count + failure_count AS FLOAT)".to_string(),
      )
      .execute()
      .await
      .map_err(|e| SignatureError::DatabaseQuery(e.to_string()))?;

    debug!(id = signature_id, "outcome recorded");
    Ok(())
  }

  /// Count the number of signatures in the database.
  pub async fn count(&self) -> usize {
    match &self.table {
      Some(t) => t.count_rows(None).await.unwrap_or(0),
      None => 0,
    }
  }

  // -----------------------------------------------------------------------
  // Internal helpers
  // -----------------------------------------------------------------------

  /// Build an Arrow schema for the signatures table.
  fn schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
      Field::new("id", DataType::Utf8, false),
      Field::new("description", DataType::Utf8, false),
      Field::new("symptoms", DataType::Utf8, false), // JSON-encoded Vec<String>
      Field::new("fix_package_id", DataType::Utf8, false),
      Field::new("platform", DataType::Utf8, false),
      Field::new("category", DataType::Utf8, false),
      Field::new("success_count", DataType::Int32, false),
      Field::new("failure_count", DataType::Int32, false),
      Field::new("confidence", DataType::Float32, false),
      Field::new(
        "vector",
        DataType::FixedSizeList(
          Arc::new(Field::new("item", DataType::Float32, true)),
          EMBEDDING_DIMS,
        ),
        true,
      ),
    ]))
  }

  /// Convert a single signature + embedding into a RecordBatch.
  fn signature_to_batch(
    &self,
    sig: &ProblemSignature,
    embedding: &[f32],
  ) -> Result<RecordBatch, SignatureError> {
    let symptoms_json = serde_json::to_string(&sig.symptoms)?;

    let schema = Self::schema();

    let vector_array = FixedSizeListArray::from_iter_primitive::<Float32Type, _, _>(
      vec![Some(embedding.iter().map(|v| Some(*v)).collect::<Vec<_>>())],
      EMBEDDING_DIMS,
    );

    let batch = RecordBatch::try_new(
      schema,
      vec![
        Arc::new(StringArray::from(vec![sig.id.as_str()])),
        Arc::new(StringArray::from(vec![sig.description.as_str()])),
        Arc::new(StringArray::from(vec![symptoms_json.as_str()])),
        Arc::new(StringArray::from(vec![sig.fix_package_id.as_str()])),
        Arc::new(StringArray::from(vec![sig.platform.as_str()])),
        Arc::new(StringArray::from(vec![sig.category.as_str()])),
        Arc::new(Int32Array::from(vec![sig.success_count as i32])),
        Arc::new(Int32Array::from(vec![sig.failure_count as i32])),
        Arc::new(Float32Array::from(vec![sig.confidence])),
        Arc::new(vector_array),
      ],
    )?;

    Ok(batch)
  }

  /// Convert multiple signatures + embeddings into a single RecordBatch.
  fn signatures_to_batch(
    &self,
    sigs: &[ProblemSignature],
    embeddings: &[Vec<f32>],
  ) -> Result<RecordBatch, SignatureError> {
    let schema = Self::schema();

    let ids: Vec<&str> = sigs.iter().map(|s| s.id.as_str()).collect();
    let descriptions: Vec<&str> = sigs.iter().map(|s| s.description.as_str()).collect();
    let symptoms_jsons: Vec<String> = sigs
      .iter()
      .map(|s| serde_json::to_string(&s.symptoms))
      .collect::<Result<Vec<_>, _>>()?;
    let symptoms_refs: Vec<&str> = symptoms_jsons.iter().map(|s| s.as_str()).collect();
    let fix_ids: Vec<&str> = sigs.iter().map(|s| s.fix_package_id.as_str()).collect();
    let platforms: Vec<&str> = sigs.iter().map(|s| s.platform.as_str()).collect();
    let categories: Vec<&str> = sigs.iter().map(|s| s.category.as_str()).collect();
    let success_counts: Vec<i32> = sigs.iter().map(|s| s.success_count as i32).collect();
    let failure_counts: Vec<i32> = sigs.iter().map(|s| s.failure_count as i32).collect();
    let confidences: Vec<f32> = sigs.iter().map(|s| s.confidence).collect();

    let vector_data: Vec<Option<Vec<Option<f32>>>> = embeddings
      .iter()
      .map(|e| Some(e.iter().map(|v| Some(*v)).collect()))
      .collect();

    let vector_array =
      FixedSizeListArray::from_iter_primitive::<Float32Type, _, _>(vector_data, EMBEDDING_DIMS);

    let batch = RecordBatch::try_new(
      schema,
      vec![
        Arc::new(StringArray::from(ids)),
        Arc::new(StringArray::from(descriptions)),
        Arc::new(StringArray::from(symptoms_refs)),
        Arc::new(StringArray::from(fix_ids)),
        Arc::new(StringArray::from(platforms)),
        Arc::new(StringArray::from(categories)),
        Arc::new(Int32Array::from(success_counts)),
        Arc::new(Int32Array::from(failure_counts)),
        Arc::new(Float32Array::from(confidences)),
        Arc::new(vector_array),
      ],
    )?;

    Ok(batch)
  }

  /// Parse a RecordBatch from a search result into `ProblemMatch` values.
  ///
  /// LanceDB adds a `_distance` column to search results automatically.
  fn batch_to_matches(
    &self,
    batch: &RecordBatch,
    threshold: f32,
  ) -> Result<Vec<ProblemMatch>, SignatureError> {
    let num_rows = batch.num_rows();
    if num_rows == 0 {
      return Ok(Vec::new());
    }

    let ids = batch
      .column_by_name("id")
      .and_then(|c| c.as_any().downcast_ref::<StringArray>())
      .ok_or_else(|| SignatureError::DatabaseQuery("missing 'id' column".into()))?;

    let descriptions = batch
      .column_by_name("description")
      .and_then(|c| c.as_any().downcast_ref::<StringArray>())
      .ok_or_else(|| SignatureError::DatabaseQuery("missing 'description' column".into()))?;

    let symptoms_col = batch
      .column_by_name("symptoms")
      .and_then(|c| c.as_any().downcast_ref::<StringArray>())
      .ok_or_else(|| SignatureError::DatabaseQuery("missing 'symptoms' column".into()))?;

    let fix_ids = batch
      .column_by_name("fix_package_id")
      .and_then(|c| c.as_any().downcast_ref::<StringArray>())
      .ok_or_else(|| SignatureError::DatabaseQuery("missing 'fix_package_id' column".into()))?;

    let platforms = batch
      .column_by_name("platform")
      .and_then(|c| c.as_any().downcast_ref::<StringArray>())
      .ok_or_else(|| SignatureError::DatabaseQuery("missing 'platform' column".into()))?;

    let categories = batch
      .column_by_name("category")
      .and_then(|c| c.as_any().downcast_ref::<StringArray>())
      .ok_or_else(|| SignatureError::DatabaseQuery("missing 'category' column".into()))?;

    let success_counts = batch
      .column_by_name("success_count")
      .and_then(|c| c.as_any().downcast_ref::<Int32Array>())
      .ok_or_else(|| SignatureError::DatabaseQuery("missing 'success_count' column".into()))?;

    let failure_counts = batch
      .column_by_name("failure_count")
      .and_then(|c| c.as_any().downcast_ref::<Int32Array>())
      .ok_or_else(|| SignatureError::DatabaseQuery("missing 'failure_count' column".into()))?;

    let confidences = batch
      .column_by_name("confidence")
      .and_then(|c| c.as_any().downcast_ref::<Float32Array>())
      .ok_or_else(|| SignatureError::DatabaseQuery("missing 'confidence' column".into()))?;

    let distances = batch
      .column_by_name("_distance")
      .and_then(|c| c.as_any().downcast_ref::<Float32Array>())
      .ok_or_else(|| SignatureError::DatabaseQuery("missing '_distance' column".into()))?;

    let mut matches = Vec::with_capacity(num_rows);

    for i in 0..num_rows {
      let distance = distances.value(i);

      // Filter by distance threshold
      if distance > threshold {
        continue;
      }

      // Convert L2 distance to a similarity score (0.0-1.0).
      // similarity = 1.0 / (1.0 + distance)
      let similarity = 1.0 / (1.0 + distance);

      let symptoms: Vec<String> = serde_json::from_str(symptoms_col.value(i)).unwrap_or_default();

      let sig = ProblemSignature {
        id: ids.value(i).to_string(),
        description: descriptions.value(i).to_string(),
        symptoms,
        fix_package_id: fix_ids.value(i).to_string(),
        platform: platforms.value(i).to_string(),
        category: categories.value(i).to_string(),
        success_count: success_counts.value(i) as u32,
        failure_count: failure_counts.value(i) as u32,
        confidence: confidences.value(i),
      };

      matches.push(ProblemMatch {
        signature: sig,
        similarity,
        distance,
      });
    }

    Ok(matches)
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[cfg(feature = "local-ml")]
  #[test]
  fn schema_has_correct_fields() {
    let schema = ProblemDb::schema();
    assert_eq!(schema.fields().len(), 10);
    assert!(schema.field_with_name("id").is_ok());
    assert!(schema.field_with_name("vector").is_ok());
    assert!(schema.field_with_name("confidence").is_ok());
  }

  #[test]
  fn problem_signature_serialization() {
    let sig = ProblemSignature {
      id: "test-id".into(),
      description: "Test problem".into(),
      symptoms: vec!["symptom1".into(), "symptom2".into()],
      fix_package_id: "fix-001".into(),
      platform: "all".into(),
      category: "test".into(),
      success_count: 10,
      failure_count: 2,
      confidence: 0.83,
    };

    let json = serde_json::to_string(&sig).expect("serialize");
    let deser: ProblemSignature = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(deser.id, "test-id");
    assert_eq!(deser.symptoms.len(), 2);
  }
}
