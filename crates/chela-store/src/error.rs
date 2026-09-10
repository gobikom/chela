use std::fmt::{Display, Formatter};

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Sqlite(rusqlite::Error),
    NotFound(String),
    TooLarge {
        size: u64,
        cap: u64,
    },
    Corrupt {
        ref_id: String,
        expected_sha: String,
        actual_sha: String,
    },
}

impl Display for StoreError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "store I/O error: {e}"),
            Self::Sqlite(e) => write!(f, "store SQLite error: {e}"),
            Self::NotFound(id) => write!(f, "ref not found: {id}"),
            Self::TooLarge { size, cap } => {
                write!(f, "content too large: {size} bytes (cap {cap})")
            }
            Self::Corrupt {
                ref_id,
                expected_sha,
                actual_sha,
            } => {
                write!(
                    f,
                    "corrupt blob for ref {ref_id}: expected sha {expected_sha}, got {actual_sha}"
                )
            }
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;
