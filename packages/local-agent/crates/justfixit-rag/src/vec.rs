use rusqlite::Connection;

use crate::error::{RagError, Result};
use crate::types::DocType;

#[derive(Debug, Clone)]
pub struct VecResult {
  pub doc_id: String,
  pub distance: f32,
  pub doc_type: DocType,
}

/// Initialize the sqlite-vec extension for all new connections.
///
/// # Safety
/// This calls `sqlite3_auto_extension` with the sqlite-vec init function.
/// The sqlite-vec crate guarantees the function pointer is valid.
#[allow(unsafe_code, clippy::missing_transmute_annotations)]
pub fn init_vec_extension() {
  use sqlite_vec::sqlite3_vec_init;
  unsafe {
    rusqlite::ffi::sqlite3_auto_extension(Some(std::mem::transmute(sqlite3_vec_init as *const ())));
  }
}

pub fn create_vec_tables(conn: &Connection) -> Result<()> {
  for doc_type in &DocType::ALL {
    let table = vec_table_name(*doc_type);
    conn.execute_batch(&format!(
      "CREATE VIRTUAL TABLE IF NOT EXISTS {table} USING vec0(
                doc_id TEXT PRIMARY KEY,
                embedding float[768]
            );"
    ))?;
  }

  conn.execute_batch(
    "CREATE TABLE IF NOT EXISTS embeddings_meta (
            doc_type TEXT NOT NULL,
            doc_id TEXT NOT NULL,
            model TEXT NOT NULL,
            dims INTEGER NOT NULL,
            computed_at TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (doc_type, doc_id)
        );",
  )?;

  Ok(())
}

pub fn insert_embedding(
  conn: &Connection,
  doc_type: DocType,
  doc_id: &str,
  embedding: &[f32],
) -> Result<()> {
  let table = vec_table_name(doc_type);
  let blob = embedding_to_blob(embedding);
  conn.execute(
    &format!("INSERT OR REPLACE INTO {table} (doc_id, embedding) VALUES (?1, ?2)"),
    rusqlite::params![doc_id, blob],
  )?;

  conn.execute(
        "INSERT OR REPLACE INTO embeddings_meta (doc_type, doc_id, model, dims, computed_at) VALUES (?1, ?2, ?3, ?4, datetime('now'))",
        rusqlite::params![doc_type.label(), doc_id, "nomic-embed-text", i64::try_from(embedding.len()).unwrap_or(i64::MAX)],
    )?;

  Ok(())
}

pub fn search_similar(
  conn: &Connection,
  doc_type: DocType,
  query_embedding: &[f32],
  limit: usize,
) -> Result<Vec<VecResult>> {
  let table = vec_table_name(doc_type);
  let blob = embedding_to_blob(query_embedding);
  let mut stmt = conn.prepare(&format!(
    "SELECT doc_id, distance FROM {table} WHERE embedding MATCH ?1 AND k = ?2"
  ))?;

  let rows = stmt.query_map(
    rusqlite::params![blob, i64::try_from(limit).unwrap_or(i64::MAX)],
    |row| {
      Ok(VecResult {
        doc_id: row.get(0)?,
        distance: row.get(1)?,
        doc_type,
      })
    },
  )?;

  let mut results = Vec::new();
  for row in rows {
    results.push(row?);
  }
  Ok(results)
}

pub fn search_similar_all(
  conn: &Connection,
  query_embedding: &[f32],
  limit: usize,
) -> Result<Vec<VecResult>> {
  let mut all_results = Vec::new();
  for &doc_type in &DocType::ALL {
    match search_similar(conn, doc_type, query_embedding, limit) {
      Ok(results) => all_results.extend(results),
      Err(RagError::Database(ref e)) if e.to_string().contains("no such table") => {}
      Err(e) => return Err(e),
    }
  }
  all_results.sort_by(|a, b| {
    a.distance
      .partial_cmp(&b.distance)
      .unwrap_or(std::cmp::Ordering::Equal)
  });
  all_results.truncate(limit);
  Ok(all_results)
}

pub fn get_precomputed_embedding(
  conn: &Connection,
  doc_type: DocType,
  doc_id: &str,
) -> Result<Option<Vec<f32>>> {
  let table = vec_table_name(doc_type);
  let mut stmt = conn.prepare(&format!("SELECT embedding FROM {table} WHERE doc_id = ?1"))?;

  let result = stmt.query_row(rusqlite::params![doc_id], |row| {
    let blob: Vec<u8> = row.get(0)?;
    Ok(blob_to_embedding(&blob))
  });

  match result {
    Ok(embedding) => Ok(Some(embedding)),
    Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
    Err(e) => Err(RagError::Database(e)),
  }
}

const fn vec_table_name(doc_type: DocType) -> &'static str {
  match doc_type {
    DocType::Fix => "fixes_vec",
    DocType::Outcome => "outcomes_vec",
    DocType::TrainingPair => "training_pairs_vec",
    DocType::Signature => "signatures_vec",
    DocType::VersionMapping => "version_mappings_vec",
    DocType::Research => "research_vec",
  }
}

fn embedding_to_blob(embedding: &[f32]) -> Vec<u8> {
  embedding.iter().flat_map(|f| f.to_le_bytes()).collect()
}

fn blob_to_embedding(blob: &[u8]) -> Vec<f32> {
  blob
    .chunks_exact(4)
    .map(|chunk| f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
    .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: all unwraps are on in-memory DB ops that cannot fail
#[allow(clippy::cast_precision_loss)] // intentional: seed values for test embeddings fit in f32
#[allow(clippy::suboptimal_flops)] // intentional: test embedding formula, not production math
#[allow(clippy::approx_constant)] // 3.14 is test blob data, not a pi approximation
mod tests {
  use super::*;

  fn setup_vec_db() -> Connection {
    init_vec_extension();
    let conn = Connection::open_in_memory().unwrap();
    create_vec_tables(&conn).unwrap();
    conn
  }

  fn make_embedding(seed: f32, dims: usize) -> Vec<f32> {
    (0..dims).map(|i| (seed + i as f32 * 0.01).sin()).collect()
  }

  #[test]
  fn vec_extension_loads_and_tables_created() {
    let conn = setup_vec_db();
    let version: String = conn
      .query_row("SELECT vec_version()", [], |r| r.get(0))
      .unwrap();
    assert!(version.starts_with('v'), "sqlite-vec version: {version}");
  }

  #[test]
  fn insert_and_retrieve_by_cosine_similarity() {
    let conn = setup_vec_db();

    let emb1 = make_embedding(1.0, 768);
    let emb2 = make_embedding(2.0, 768);
    insert_embedding(&conn, DocType::Fix, "fix-1", &emb1).unwrap();
    insert_embedding(&conn, DocType::Fix, "fix-2", &emb2).unwrap();

    let results = search_similar(&conn, DocType::Fix, &emb1, 10).unwrap();
    assert!(!results.is_empty(), "should find similar vectors");
    assert_eq!(results[0].doc_id, "fix-1", "closest match should be itself");
  }

  #[test]
  fn vec_results_ordered_by_distance() {
    let conn = setup_vec_db();

    let base = make_embedding(1.0, 768);
    let near = make_embedding(1.1, 768);
    let far = make_embedding(5.0, 768);

    insert_embedding(&conn, DocType::Fix, "near", &near).unwrap();
    insert_embedding(&conn, DocType::Fix, "far", &far).unwrap();

    let results = search_similar(&conn, DocType::Fix, &base, 10).unwrap();
    assert!(results.len() >= 2);
    assert!(
      results[0].distance <= results[1].distance,
      "results should be ordered nearest first: {} <= {}",
      results[0].distance,
      results[1].distance
    );
  }

  #[test]
  fn precomputed_embedding_roundtrip() {
    let conn = setup_vec_db();

    let emb = make_embedding(3.0, 768);
    insert_embedding(&conn, DocType::Research, "res-1", &emb).unwrap();

    let retrieved = get_precomputed_embedding(&conn, DocType::Research, "res-1")
      .unwrap()
      .expect("should find embedding");
    assert_eq!(retrieved.len(), 768);

    let none = get_precomputed_embedding(&conn, DocType::Research, "nonexistent").unwrap();
    assert!(none.is_none());
  }

  #[test]
  fn embedding_dimensions_768() {
    let emb = make_embedding(1.0, 768);
    assert_eq!(emb.len(), 768, "nomic-embed-text produces 768-dim vectors");
  }

  #[test]
  fn embeddings_meta_tracked() {
    let conn = setup_vec_db();

    let emb = make_embedding(1.0, 768);
    insert_embedding(&conn, DocType::Fix, "fix-meta-test", &emb).unwrap();

    let (model, dims): (String, i64) = conn
      .query_row(
        "SELECT model, dims FROM embeddings_meta WHERE doc_type = ?1 AND doc_id = ?2",
        rusqlite::params!["fix", "fix-meta-test"],
        |row| Ok((row.get(0)?, row.get(1)?)),
      )
      .unwrap();

    assert_eq!(model, "nomic-embed-text");
    assert_eq!(dims, 768);
  }

  #[test]
  fn search_similar_all_doc_types() {
    let conn = setup_vec_db();

    let emb1 = make_embedding(1.0, 768);
    let emb2 = make_embedding(1.1, 768);
    insert_embedding(&conn, DocType::Fix, "fix-all", &emb1).unwrap();
    insert_embedding(&conn, DocType::Research, "res-all", &emb2).unwrap();

    let results = search_similar_all(&conn, &emb1, 10).unwrap();
    assert!(results.len() >= 2);

    let types: std::collections::HashSet<_> = results.iter().map(|r| r.doc_type).collect();
    assert!(
      types.len() > 1,
      "should return results from multiple doc types"
    );
  }

  #[test]
  fn blob_roundtrip() {
    let original: Vec<f32> = vec![1.0, -2.5, 3.14, 0.0, f32::MAX, f32::MIN];
    let blob = embedding_to_blob(&original);
    let decoded = blob_to_embedding(&blob);
    assert_eq!(original, decoded);
  }
}
