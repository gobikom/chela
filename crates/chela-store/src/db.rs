use rusqlite::{params, Connection, OptionalExtension};

use crate::error::{Result, StoreError};
use crate::manifest::{ListFilter, Manifest, PutOpts};
use crate::ref_id::generate_ref_id;

pub fn init_store_db(db: &Connection) -> Result<()> {
    db.pragma_update(None, "journal_mode", "WAL")?;
    db.pragma_update(None, "busy_timeout", 5000)?;
    db.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS blobs (
            sha256     TEXT PRIMARY KEY,
            size_bytes INTEGER NOT NULL,
            mime_type  TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        );
        CREATE TABLE IF NOT EXISTS refs (
            ref_id     TEXT PRIMARY KEY,
            sha256     TEXT NOT NULL REFERENCES blobs(sha256),
            summary    TEXT NOT NULL DEFAULT '',
            agent_id   TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_refs_sha256 ON refs(sha256);
        CREATE INDEX IF NOT EXISTS idx_refs_expires ON refs(expires_at);
        "#,
    )?;
    Ok(())
}

pub fn insert_blob(db: &Connection, sha256: &str, size_bytes: u64, mime_type: &str) -> Result<()> {
    db.execute(
        "INSERT OR IGNORE INTO blobs (sha256, size_bytes, mime_type) VALUES (?1, ?2, ?3)",
        params![sha256, size_bytes, mime_type],
    )?;
    Ok(())
}

pub fn insert_ref(
    db: &Connection,
    sha256: &str,
    opts: &PutOpts,
    _blob_dir: &std::path::Path,
) -> Result<String> {
    let ttl_hours = opts.ttl_hours.unwrap_or(168); // 7 days default
    let summary = opts.summary.as_deref().unwrap_or("");
    let agent_id = opts.agent_id.as_deref().unwrap_or("");
    let expires = format!("+{ttl_hours} hours");

    let mut ref_id = generate_ref_id();
    let sql = "INSERT INTO refs (ref_id, sha256, summary, agent_id, expires_at) VALUES (?1, ?2, ?3, ?4, strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?5))";

    match db.execute(sql, params![ref_id, sha256, summary, agent_id, expires]) {
        Ok(_) => Ok(ref_id),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            ref_id = generate_ref_id();
            db.execute(sql, params![ref_id, sha256, summary, agent_id, expires])?;
            Ok(ref_id)
        }
        Err(e) => Err(e.into()),
    }
}

pub fn get_manifest(db: &Connection, ref_id: &str, blob_dir: &std::path::Path) -> Result<Manifest> {
    let row = db
        .query_row(
            "SELECT r.ref_id, r.sha256, b.size_bytes, b.mime_type, r.summary, r.created_at, r.expires_at, r.agent_id FROM refs r JOIN blobs b ON r.sha256 = b.sha256 WHERE r.ref_id = ?1",
            [ref_id],
            |row| {
                let sha: String = row.get(1)?;
                let blob_path = blob_dir.join(&sha[..2]).join(&sha);
                Ok(Manifest {
                    ref_id: row.get(0)?,
                    sha256: sha,
                    size_bytes: row.get::<_, i64>(2)? as u64,
                    mime_type: row.get(3)?,
                    summary: row.get(4)?,
                    blob_path,
                    created_at: row.get(5)?,
                    expires_at: row.get(6)?,
                    agent_id: row.get(7)?,
                })
            },
        )
        .optional()?;

    row.ok_or_else(|| StoreError::NotFound(ref_id.to_string()))
}

pub fn list_refs(
    db: &Connection,
    filter: &ListFilter,
    blob_dir: &std::path::Path,
) -> Result<Vec<Manifest>> {
    let limit = filter.limit.unwrap_or(50);
    let mut sql = String::from(
        "SELECT r.ref_id, r.sha256, b.size_bytes, b.mime_type, r.summary, r.created_at, r.expires_at, r.agent_id FROM refs r JOIN blobs b ON r.sha256 = b.sha256 WHERE 1=1",
    );
    let mut bind_values: Vec<String> = Vec::new();
    if let Some(agent) = &filter.agent_id {
        bind_values.push(agent.clone());
        sql.push_str(&format!(" AND r.agent_id = ?{}", bind_values.len()));
    }
    if let Some(hours) = filter.since_hours {
        let since = format!("-{hours} hours");
        bind_values.push(since);
        sql.push_str(&format!(
            " AND r.created_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?{})",
            bind_values.len()
        ));
    }
    sql.push_str(&format!(" ORDER BY r.created_at DESC LIMIT {limit}"));

    let mut stmt = db.prepare(&sql)?;
    let params_refs: Vec<&dyn rusqlite::types::ToSql> = bind_values
        .iter()
        .map(|v| v as &dyn rusqlite::types::ToSql)
        .collect();
    let rows = stmt.query_map(params_refs.as_slice(), |row| {
        let sha: String = row.get(1)?;
        let blob_path = blob_dir.join(&sha[..2]).join(&sha);
        Ok(Manifest {
            ref_id: row.get(0)?,
            sha256: sha,
            size_bytes: row.get::<_, i64>(2)? as u64,
            mime_type: row.get(3)?,
            summary: row.get(4)?,
            blob_path,
            created_at: row.get(5)?,
            expires_at: row.get(6)?,
            agent_id: row.get(7)?,
        })
    })?;

    let mut manifests = Vec::new();
    for row in rows {
        manifests.push(row?);
    }
    Ok(manifests)
}

pub fn delete_ref(db: &Connection, ref_id: &str) -> Result<()> {
    db.execute("DELETE FROM refs WHERE ref_id = ?1", [ref_id])?;
    Ok(())
}

pub fn gc_expired_refs(db: &Connection) -> Result<u32> {
    let count = db.execute(
        "DELETE FROM refs WHERE ref_id IN (SELECT ref_id FROM refs WHERE expires_at <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now') LIMIT 100)",
        [],
    )?;
    Ok(count as u32)
}

pub fn gc_orphan_blob_shas(db: &Connection) -> Result<Vec<String>> {
    let mut stmt = db.prepare(
        "SELECT sha256 FROM blobs WHERE sha256 NOT IN (SELECT DISTINCT sha256 FROM refs)",
    )?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    let mut shas = Vec::new();
    for row in rows {
        shas.push(row?);
    }
    for sha in &shas {
        db.execute("DELETE FROM blobs WHERE sha256 = ?1", [sha])?;
    }
    Ok(shas)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        init_store_db(&db).unwrap();
        db
    }

    #[test]
    fn insert_and_get_manifest() {
        let db = test_db();
        let blob_dir = std::path::Path::new("/tmp/blobs");
        insert_blob(&db, "aabbcc", 100, "text/plain").unwrap();
        let ref_id = insert_ref(
            &db,
            "aabbcc",
            &PutOpts {
                summary: Some("test".into()),
                ..Default::default()
            },
            blob_dir,
        )
        .unwrap();
        let m = get_manifest(&db, &ref_id, blob_dir).unwrap();
        assert_eq!(m.sha256, "aabbcc");
        assert_eq!(m.summary, "test");
        assert_eq!(m.size_bytes, 100);
    }

    #[test]
    fn delete_ref_and_gc() {
        let db = test_db();
        let blob_dir = std::path::Path::new("/tmp/blobs");
        insert_blob(&db, "deadbeef", 50, "text/plain").unwrap();
        let ref_id = insert_ref(&db, "deadbeef", &PutOpts::default(), blob_dir).unwrap();
        delete_ref(&db, &ref_id).unwrap();
        let orphans = gc_orphan_blob_shas(&db).unwrap();
        assert!(orphans.contains(&"deadbeef".to_string()));
    }

    #[test]
    fn dedup_blob_insert() {
        let db = test_db();
        insert_blob(&db, "same_sha", 100, "text/plain").unwrap();
        insert_blob(&db, "same_sha", 100, "text/plain").unwrap();
        let count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM blobs WHERE sha256 = 'same_sha'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn list_with_filter() {
        let db = test_db();
        let blob_dir = std::path::Path::new("/tmp/blobs");
        insert_blob(&db, "sha1", 10, "text/plain").unwrap();
        insert_ref(
            &db,
            "sha1",
            &PutOpts {
                agent_id: Some("agent-a".into()),
                ..Default::default()
            },
            blob_dir,
        )
        .unwrap();
        insert_ref(
            &db,
            "sha1",
            &PutOpts {
                agent_id: Some("agent-b".into()),
                ..Default::default()
            },
            blob_dir,
        )
        .unwrap();

        let all = list_refs(&db, &ListFilter::default(), blob_dir).unwrap();
        assert_eq!(all.len(), 2);

        let filtered = list_refs(
            &db,
            &ListFilter {
                agent_id: Some("agent-a".into()),
                ..Default::default()
            },
            blob_dir,
        )
        .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].agent_id, "agent-a");
    }
}
