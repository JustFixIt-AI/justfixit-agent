use rusqlite::Connection;

use crate::error::Result;

pub fn create_tables(conn: &Connection) -> Result<()> {
  conn.execute_batch(
    "
        CREATE TABLE IF NOT EXISTS corpus_meta (
            doc_type TEXT NOT NULL,
            doc_id   TEXT NOT NULL,
            inserted_at TEXT NOT NULL DEFAULT (datetime('now')),
            demotion_factor REAL NOT NULL DEFAULT 1.0,
            PRIMARY KEY (doc_type, doc_id)
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS fixes_fts USING fts5(
            id, name, description, category, platform, steps,
            columnsize=0, detail='full'
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS outcomes_fts USING fts5(
            id, problem, fix_id, model, success_text, chain_metadata,
            columnsize=0, detail='full'
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS training_pairs_fts USING fts5(
            id, problem, symptoms, resolution,
            columnsize=0, detail='full'
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS signatures_fts USING fts5(
            id, error_code, symptoms, fix_package_id, platform, category, arch, os_version,
            columnsize=0, detail='full'
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS version_mappings_fts USING fts5(
            id, app_name, version, known_conflicts, fix_ids,
            columnsize=0, detail='full'
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS research_fts USING fts5(
            id, title, content_text, category, source_file,
            columnsize=0, detail='full'
        );
        ",
  )?;
  Ok(())
}

pub fn migrate_add_demotion_factor(conn: &Connection) -> Result<()> {
  let has_column: bool = conn
    .prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='corpus_meta'")?
    .query_row([], |row| row.get::<_, String>(0))
    .is_ok_and(|sql| sql.contains("demotion_factor"));

  if !has_column {
    conn.execute_batch(
      "ALTER TABLE corpus_meta ADD COLUMN demotion_factor REAL NOT NULL DEFAULT 1.0;",
    )?;
  }
  Ok(())
}

pub fn drop_fts_tables(conn: &Connection) -> Result<()> {
  conn.execute_batch(
    "
        DROP TABLE IF EXISTS fixes_fts;
        DROP TABLE IF EXISTS outcomes_fts;
        DROP TABLE IF EXISTS training_pairs_fts;
        DROP TABLE IF EXISTS signatures_fts;
        DROP TABLE IF EXISTS version_mappings_fts;
        DROP TABLE IF EXISTS research_fts;
        DELETE FROM corpus_meta;
        ",
  )?;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn creates_all_fts5_tables() {
    let conn = Connection::open_in_memory().expect("open in-memory db");
    create_tables(&conn).expect("create tables");

    let tables: Vec<String> = conn
      .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
      .expect("prepare")
      .query_map([], |row| row.get(0))
      .expect("query")
      .filter_map(std::result::Result::ok)
      .collect();

    assert!(tables.contains(&"corpus_meta".to_string()));
    assert!(tables.contains(&"fixes_fts".to_string()));
    assert!(tables.contains(&"outcomes_fts".to_string()));
    assert!(tables.contains(&"training_pairs_fts".to_string()));
    assert!(tables.contains(&"signatures_fts".to_string()));
    assert!(tables.contains(&"version_mappings_fts".to_string()));
    assert!(tables.contains(&"research_fts".to_string()));
  }

  #[test]
  fn create_tables_is_idempotent() {
    let conn = Connection::open_in_memory().expect("open in-memory db");
    create_tables(&conn).expect("first create");
    create_tables(&conn).expect("second create should not error");
  }
}
