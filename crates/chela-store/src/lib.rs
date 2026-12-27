pub mod blob;
pub mod db;
pub mod error;
pub mod manifest;
pub mod mime;
pub mod ref_id;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;

pub use error::{Result, StoreError};
pub use manifest::{GcStats, ListFilter, LoadRange, Manifest, PutOpts};

pub struct ContentStore {
    db: Option<Connection>,
    store_dir: PathBuf,
    blob_dir: PathBuf,
    degraded: bool,
    last_gc_unix: u64,
}

impl ContentStore {
    pub fn open(data_dir: &Path) -> Self {
        let store_dir = match resolve_store_dir(data_dir) {
            Ok(dir) => dir,
            Err(e) => {
                chela_transport::feprintln!("content-store: {e}");
                return Self {
                    db: None,
                    store_dir: PathBuf::new(),
                    blob_dir: PathBuf::new(),
                    degraded: true,
                    last_gc_unix: 0,
                };
            }
        };
        let blob_dir = store_dir.join("blobs");
        let db_path = store_dir.join("content.db");

        if let Err(e) = fs::create_dir_all(&blob_dir) {
            chela_transport::feprintln!("content-store: failed to create store dir: {e}");
            return Self {
                db: None,
                store_dir,
                blob_dir,
                degraded: true,
                last_gc_unix: 0,
            };
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o700));
        }

        let db = match Connection::open(&db_path) {
            Ok(conn) => conn,
            Err(e) => {
                chela_transport::feprintln!("content-store: failed to open SQLite: {e}");
                return Self {
                    db: None,
                    store_dir,
                    blob_dir,
                    degraded: true,
                    last_gc_unix: 0,
                };
            }
        };

        if let Err(e) = db::init_store_db(&db) {
            chela_transport::feprintln!("content-store: failed to init schema: {e}");
            return Self {
                db: None,
                store_dir,
                blob_dir,
                degraded: true,
                last_gc_unix: 0,
            };
        }

        let mut store = Self {
            db: Some(db),
            store_dir,
            blob_dir,
            degraded: false,
            last_gc_unix: 0,
        };
        let _ = store.gc();
        store
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    fn db(&self) -> Result<&Connection> {
        self.db
            .as_ref()
            .ok_or_else(|| StoreError::Io(std::io::Error::other("content store is degraded")))
    }

    pub fn put(&mut self, content: &[u8], path_hint: &Path, opts: &PutOpts) -> Result<Manifest> {
        let db = self.db()?;
        let mime = opts
            .mime_type
            .clone()
            .unwrap_or_else(|| mime::detect_mime(path_hint, content));

        let summary = opts.summary.clone().unwrap_or_else(|| {
            if let Ok(text) = std::str::from_utf8(content) {
                let trimmed = text.trim();
                if trimmed.len() <= 200 {
                    trimmed.to_string()
                } else {
                    let truncated = &trimmed[..trimmed.ceil_char_boundary(200)];
                    let end = truncated.rfind(' ').unwrap_or(truncated.len());
                    format!("{}...", &truncated[..end])
                }
            } else {
                String::new()
            }
        });

        let (sha, _blob_path) = blob::write_blob(&self.blob_dir, content)?;

        let tx = db.unchecked_transaction()?;
        db::insert_blob(&tx, &sha, content.len() as u64, &mime)?;
        let mut put_opts = opts.clone();
        put_opts.summary = Some(summary);
        let ref_id = db::insert_ref(&tx, &sha, &put_opts, &self.blob_dir)?;
        tx.commit()?;

        db::get_manifest(db, &ref_id, &self.blob_dir)
    }

    pub fn put_file(&mut self, file_path: &Path, opts: &PutOpts) -> Result<Manifest> {
        let content = fs::read(file_path)?;
        self.put(&content, file_path, opts)
    }

    pub fn peek(&self, ref_id: &str) -> Result<Manifest> {
        let id = ref_id::parse_ref(ref_id);
        let db = self.db()?;
        db::get_manifest(db, id, &self.blob_dir)
    }

    pub fn load(&self, ref_id: &str, range: Option<&LoadRange>) -> Result<Vec<u8>> {
        let id = ref_id::parse_ref(ref_id);
        let db = self.db()?;
        let manifest = db::get_manifest(db, id, &self.blob_dir)?;

        match blob::read_blob(&self.blob_dir, &manifest.sha256, range) {
            Ok(data) => Ok(data),
            Err(StoreError::NotFound(_)) => {
                chela_transport::feprintln!(
                    "content-store: blob missing for ref {id}, cleaning dangling row"
                );
                let _ = db::delete_ref(db, id);
                Err(StoreError::Corrupt {
                    ref_id: id.to_string(),
                    expected_sha: manifest.sha256,
                    actual_sha: String::new(),
                })
            }
            Err(e) => Err(e),
        }
    }

    pub fn list(&self, filter: &ListFilter) -> Result<Vec<Manifest>> {
        let db = self.db()?;
        db::list_refs(db, filter, &self.blob_dir)
    }

    pub fn delete_ref(&self, ref_id: &str) -> Result<()> {
        let id = ref_id::parse_ref(ref_id);
        let db = self.db()?;
        db::delete_ref(db, id)
    }

    pub fn gc(&mut self) -> Result<GcStats> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if now.saturating_sub(self.last_gc_unix) < 1800 {
            return Ok(GcStats::default());
        }
        self.last_gc_unix = now;

        let db = self.db()?;
        let tx = db.unchecked_transaction()?;
        let refs_expired = db::gc_expired_refs(&tx)?;
        let orphan_shas = db::gc_orphan_blob_shas(&tx)?;
        let mut bytes_freed = 0u64;
        for sha in &orphan_shas {
            bytes_freed += blob::delete_blob(&self.blob_dir, sha)?;
        }
        tx.commit()?;

        Ok(GcStats {
            refs_expired,
            blobs_removed: orphan_shas.len() as u32,
            bytes_freed,
        })
    }

    pub fn last_gc_force(&mut self) {
        self.last_gc_unix = 0;
    }

    pub fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    pub fn blob_dir(&self) -> &Path {
        &self.blob_dir
    }
}

/// `$CHELA_STORE_DIR`, else `<chela home>/store`, else `<data_dir>/store`. The chela home
/// comes from the one `CHELA_HOME` reader (chela#157): a relative one is refused, so the
/// store never resolves against the cwd through it.
fn resolve_store_dir(
    data_dir: &Path,
) -> std::result::Result<PathBuf, chela_transport::home::RelativeChelaHome> {
    if let Some(dir) = std::env::var_os("CHELA_STORE_DIR") {
        return Ok(PathBuf::from(dir));
    }
    let home = chela_transport::home::explicit_chela_home()?;
    Ok(home.unwrap_or_else(|| data_dir.to_path_buf()).join("store"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// chela#1375: bind the store to this test's own temp dir and ignore
    /// `CHELA_HOME`/`CHELA_STORE_DIR` (which `open()` honours), so parallel
    /// tests in this module never share one store.
    fn test_store() -> (tempfile::TempDir, ContentStore) {
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("store");
        let blob_dir = store_dir.join("blobs");
        fs::create_dir_all(&blob_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o700));
        }
        let db = Connection::open(store_dir.join("content.db")).unwrap();
        db::init_store_db(&db).unwrap();
        let mut store = ContentStore {
            db: Some(db),
            store_dir,
            blob_dir,
            degraded: false,
            last_gc_unix: 0,
        };
        let _ = store.gc();
        assert!(!store.is_degraded());
        (dir, store)
    }

    #[test]
    fn put_peek_load_lifecycle() {
        let (_dir, mut store) = test_store();
        let content = b"hello content store lifecycle";
        let manifest = store
            .put(content, Path::new("test.md"), &PutOpts::default())
            .unwrap();

        assert_eq!(manifest.ref_id.len(), 10);
        assert_eq!(manifest.size_bytes, content.len() as u64);
        assert_eq!(manifest.mime_type, "text/markdown");

        let peeked = store.peek(&manifest.ref_id).unwrap();
        assert_eq!(peeked.sha256, manifest.sha256);

        let loaded = store.load(&manifest.ref_id, None).unwrap();
        assert_eq!(loaded, content);
    }

    #[test]
    fn put_with_chela_prefix() {
        let (_dir, mut store) = test_store();
        let manifest = store
            .put(b"data", Path::new("f.txt"), &PutOpts::default())
            .unwrap();
        let loaded = store
            .load(&format!("chela://{}", manifest.ref_id), None)
            .unwrap();
        assert_eq!(loaded, b"data");
    }

    #[test]
    fn dedup_two_refs_one_blob() {
        let (_dir, mut store) = test_store();
        let content = b"dedup content";
        let m1 = store
            .put(content, Path::new("a.txt"), &PutOpts::default())
            .unwrap();
        let m2 = store
            .put(content, Path::new("b.txt"), &PutOpts::default())
            .unwrap();
        assert_eq!(m1.sha256, m2.sha256);
        assert_ne!(m1.ref_id, m2.ref_id);
    }

    #[test]
    fn load_with_range() {
        let (_dir, mut store) = test_store();
        let content = b"0123456789abcdef";
        let m = store
            .put(content, Path::new("f.txt"), &PutOpts::default())
            .unwrap();
        let slice = store
            .load(
                &m.ref_id,
                Some(&LoadRange {
                    offset: 4,
                    max_bytes: 6,
                }),
            )
            .unwrap();
        assert_eq!(slice, b"456789");
    }

    #[test]
    fn auto_summary() {
        let (_dir, mut store) = test_store();
        let m = store
            .put(
                b"short text summary",
                Path::new("f.txt"),
                &PutOpts::default(),
            )
            .unwrap();
        assert_eq!(m.summary, "short text summary");
    }

    #[test]
    fn gc_removes_expired() {
        let (_dir, mut store) = test_store();
        let m = store
            .put(
                b"ephemeral",
                Path::new("f.txt"),
                &PutOpts {
                    ttl_hours: Some(0),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(m.blob_path.exists());
        store.last_gc_unix = 0;
        let stats = store.gc().unwrap();
        assert!(stats.refs_expired >= 1);
    }

    #[test]
    fn delete_ref_then_gc_removes_blob() {
        let (_dir, mut store) = test_store();
        let m = store
            .put(b"delete me", Path::new("f.txt"), &PutOpts::default())
            .unwrap();
        let blob_path = m.blob_path.clone();
        assert!(blob_path.exists());
        store.delete_ref(&m.ref_id).unwrap();
        store.last_gc_unix = 0;
        let stats = store.gc().unwrap();
        assert_eq!(stats.blobs_removed, 1);
        assert!(!blob_path.exists());
    }

    #[test]
    fn degraded_store_returns_error() {
        let store = ContentStore {
            db: None,
            store_dir: PathBuf::from("/nonexistent"),
            blob_dir: PathBuf::from("/nonexistent/blobs"),
            degraded: true,
            last_gc_unix: 0,
        };
        assert!(store.is_degraded());
        assert!(store.peek("abc").is_err());
    }

    #[test]
    fn size_cap_enforced() {
        let (_dir, mut store) = test_store();
        let big = vec![0u8; blob::MAX_BLOB_SIZE as usize + 1];
        let err = store
            .put(&big, Path::new("big.bin"), &PutOpts::default())
            .unwrap_err();
        assert!(matches!(err, StoreError::TooLarge { .. }));
    }

    #[test]
    fn empty_content_stores() {
        let (_dir, mut store) = test_store();
        let m = store
            .put(b"", Path::new("empty.txt"), &PutOpts::default())
            .unwrap();
        let loaded = store.load(&m.ref_id, None).unwrap();
        assert!(loaded.is_empty());
    }

    #[test]
    fn list_refs_works() {
        let (_dir, mut store) = test_store();
        store
            .put(
                b"a",
                Path::new("a.txt"),
                &PutOpts {
                    agent_id: Some("dev".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        store
            .put(
                b"b",
                Path::new("b.txt"),
                &PutOpts {
                    agent_id: Some("qa".into()),
                    ..Default::default()
                },
            )
            .unwrap();

        let all = store.list(&ListFilter::default()).unwrap();
        assert_eq!(all.len(), 2);

        let dev_only = store
            .list(&ListFilter {
                agent_id: Some("dev".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(dev_only.len(), 1);
    }

    /// chela#1375: a test store must be bound to its own temp dir even when the
    /// workspace run exports CHELA_HOME/CHELA_STORE_DIR. On main `open()` honours
    /// those vars and every parallel test shares one store, so `list_refs_works`
    /// saw sibling refs; the helper must ignore them.
    #[test]
    fn test_store_is_isolated_from_a_shared_chela_home() {
        // chela#279: CHELA_HOME is set on a child process only, never on this one.
        let shared = tempfile::tempdir().unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::test_store_isolation_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CHELA_HOME", shared.path())
            .env_remove("CHELA_STORE_DIR")
            .output()
            .unwrap();
        // Guards a vacuous pass: "1 passed" proves the child test ran (not filtered out) and the
        // marker line proves the planted env reached it.
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success()
                && stdout.contains("1 passed")
                && stdout.contains(&format!("chela-home-seen={:?}", shared.path())),
            "child failed or did not run: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::fs::read_dir(shared.path()).unwrap().count(),
            0,
            "the shared CHELA_HOME must not be written"
        );
    }

    /// Body of the test above. Valid in a normal run too: the store stays under its tempdir.
    #[test]
    fn test_store_isolation_child() {
        // Lets the parent tell that CHELA_HOME really reached the child (`--nocapture`).
        println!(
            "chela-home-seen={:?}",
            std::env::var_os("CHELA_HOME").unwrap_or_default()
        );
        let (dir, store) = test_store();
        let temp = dir.path().canonicalize().unwrap();
        let store_dir = store.store_dir.canonicalize().unwrap();
        assert!(
            store_dir.starts_with(&temp),
            "store escaped the test temp dir: {store_dir:?} is not under {temp:?}"
        );
    }

    /// chela#157: the store takes `CHELA_HOME` from the one reader. A relative value leaves the
    /// store degraded and writes nothing in the cwd; an empty one means unset (`data_dir`).
    #[test]
    fn chela_home_comes_from_the_authority() {
        for (case, home) in [("relative", "rel-home"), ("empty", "")] {
            let cwd = tempfile::tempdir().unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::chela_home_authority_child",
                    "--nocapture",
                ])
                .current_dir(cwd.path())
                .env("CHELA_HOME", home)
                .env_remove("CHELA_STORE_DIR")
                .env("P157_STORE_CASE", case)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains(&format!("p157-case={case}")),
                "{case}: {stdout}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let left = std::fs::read_dir(cwd.path()).unwrap().count();
            assert_eq!(left, 0, "{case}: the cwd must not be written");
        }
    }

    /// Body of the test above; a no-op unless the parent set its case.
    #[test]
    fn chela_home_authority_child() {
        let Some(case) = std::env::var_os("P157_STORE_CASE") else {
            return;
        };
        println!("p157-case={}", case.to_string_lossy());
        let data = tempfile::tempdir().unwrap();
        let store = ContentStore::open(data.path());
        if case == "relative" {
            assert!(store.is_degraded());
            assert_eq!(store.store_dir(), Path::new(""));
        } else {
            assert!(!store.is_degraded());
            assert_eq!(store.store_dir(), data.path().join("store"));
        }
    }
}
