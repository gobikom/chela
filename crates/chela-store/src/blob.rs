use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{Result, StoreError};
use crate::manifest::LoadRange;
use crate::ref_id::generate_ref_id;

pub const MAX_BLOB_SIZE: u64 = 1_048_576; // 1 MB

pub fn write_blob(store_dir: &Path, content: &[u8]) -> Result<(String, PathBuf)> {
    let size = content.len() as u64;
    if size > MAX_BLOB_SIZE {
        return Err(StoreError::TooLarge {
            size,
            cap: MAX_BLOB_SIZE,
        });
    }

    let sha = hex_sha256(content);
    let dir = store_dir.join(&sha[..2]);
    let target = dir.join(&sha);

    if target.exists() {
        if let Ok(meta) = fs::metadata(&target) {
            if meta.len() == size {
                return Ok((sha, target));
            }
        }
    }

    fs::create_dir_all(&dir)?;

    let tmp_name = format!(".tmp-{}", generate_ref_id());
    let tmp_path = dir.join(&tmp_name);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    f.write_all(content)?;
    f.sync_all()?;
    drop(f);

    fs::rename(&tmp_path, &target)?;

    Ok((sha, target))
}

pub fn read_blob(store_dir: &Path, sha256: &str, range: Option<&LoadRange>) -> Result<Vec<u8>> {
    let path = store_dir.join(&sha256[..2]).join(sha256);
    let mut f = fs::File::open(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            StoreError::NotFound(sha256.to_string())
        } else {
            StoreError::Io(e)
        }
    })?;

    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    let actual = hex_sha256(&buf);
    if actual != sha256 {
        return Err(StoreError::Corrupt {
            ref_id: String::new(),
            expected_sha: sha256.to_string(),
            actual_sha: actual,
        });
    }

    if let Some(r) = range {
        let start = (r.offset as usize).min(buf.len());
        let end = start.saturating_add(r.max_bytes as usize).min(buf.len());
        Ok(buf[start..end].to_vec())
    } else {
        Ok(buf)
    }
}

pub fn delete_blob(store_dir: &Path, sha256: &str) -> Result<u64> {
    let path = store_dir.join(&sha256[..2]).join(sha256);
    match fs::metadata(&path) {
        Ok(meta) => {
            let size = meta.len();
            match fs::remove_file(&path) {
                Ok(()) => Ok(size),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
                Err(e) => Err(e.into()),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e.into()),
    }
}

fn hex_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn write_and_read_blob() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"hello content store";
        let (sha, path) = write_blob(dir.path(), content).unwrap();
        assert!(path.exists());
        assert_eq!(sha.len(), 64);

        let loaded = read_blob(dir.path(), &sha, None).unwrap();
        assert_eq!(loaded, content);
    }

    #[test]
    fn dedup_same_content() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"dedup test";
        let (sha1, _) = write_blob(dir.path(), content).unwrap();
        let (sha2, _) = write_blob(dir.path(), content).unwrap();
        assert_eq!(sha1, sha2);
    }

    #[test]
    fn size_cap_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let big = vec![0u8; MAX_BLOB_SIZE as usize + 1];
        let err = write_blob(dir.path(), &big).unwrap_err();
        assert!(matches!(err, StoreError::TooLarge { .. }));
    }

    #[test]
    fn range_read() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"0123456789abcdef";
        let (sha, _) = write_blob(dir.path(), content).unwrap();
        let slice = read_blob(
            dir.path(),
            &sha,
            Some(&LoadRange {
                offset: 4,
                max_bytes: 6,
            }),
        )
        .unwrap();
        assert_eq!(slice, b"456789");
    }

    #[test]
    fn corrupt_detection() {
        let dir = tempfile::tempdir().unwrap();
        let (sha, path) = write_blob(dir.path(), b"original").unwrap();
        fs::write(&path, b"tampered").unwrap();
        let err = read_blob(dir.path(), &sha, None).unwrap_err();
        assert!(matches!(err, StoreError::Corrupt { .. }));
    }

    #[test]
    fn delete_blob_removes_file() {
        let dir = tempfile::tempdir().unwrap();
        let (sha, path) = write_blob(dir.path(), b"delete me").unwrap();
        assert!(path.exists());
        let freed = delete_blob(dir.path(), &sha).unwrap();
        assert!(freed > 0);
        assert!(!path.exists());
    }

    #[test]
    fn delete_nonexistent_is_ok() {
        let dir = tempfile::tempdir().unwrap();
        let freed = delete_blob(
            dir.path(),
            "0000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap();
        assert_eq!(freed, 0);
    }
}
